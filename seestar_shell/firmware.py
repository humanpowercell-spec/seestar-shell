"""
Downloads every historical Seestar APK version from APKPure and extracts the
signed firmware bundle(s) embedded in each one — every binary in the full
system update, not just the ESP32 mount firmware.

Every APK version bundles `assets/iscope` (armhf, original RPi-based S30) and,
for newer releases, `assets/iscope_64` (aarch64, RK3x-based S30/S30 Pro)
inside `asset_pack_0.apk`. Both are firmware packages in the same format
`pack.py` produces: `bzip2(tar) || RSA-1024-PKCS1v15-SHA1 signature`. The tar
holds a full system-update payload: `others/Seestar_<version>.bin` (the ESP32
image), kernel modules (`.ko`), the NPU inference runtime, camera calibration
data, and the entire Pi-side ASIAIR application — as a `.deb` in older
bundles, or already unpacked under `deb-build/` in newer ones. Where it's a
`.deb`, this recurses into it (ar -> data.tar.* -> its own file tree) so
individual binaries (`zwoair_imager`, kernel modules, etc.) are reachable the
same way regardless of which era's bundle they came from.

Every regular file found, at any nesting depth, is content-hashed and stored
once in a global content-addressed blob store — the same file appearing in
20 versions unchanged costs disk space exactly once. This is what lets us
reconstruct not just ESP32 firmware history but the full historical version
of any Pi-side binary docs/PI_SYSTEM.md or docs/ZWO_REMOTE_CONTROL.md already
named, going back to whatever APKPure retains (currently app v1.20.0 onward).

Everything lands under --output-dir (no forced subdirectory is inserted, so
point it exactly where you want the tree to grow):
  • fw_inventory.json  — master inventory, one summary record per app version
  • README.md          — narrative report: ESP32 timeline + tracked-binary timelines
  • blobs/             — content-addressed store, every unique file ever seen
  • bins/              — convenience copies of ESP32 .bin files (also in blobs/)
  • manifests/         — per-app-version full file listing (path -> blob hash)
  • metadata/          — per-app-version summary JSON (bundle/signature status)

blobs/ gets large fast (dozens of MB per Pi-side .deb, no per-file cap) and
individual blobs can exceed GitHub's 100MB hard push limit — point
--output-dir somewhere outside of any git-tracked directory (or .gitignore
blobs/ specifically) and only commit the small stuff (README, manifests,
metadata, bins/, fw_inventory.json) if the destination is a git repo.
"""

import bz2
import hashlib
import io
import json
import re
import tarfile
from datetime import datetime, timezone
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

from seestar_shell.inventory import _ver_sort_key, download_xapk, fetch_versions, load_inventory, save_inventory
from seestar_shell.pack import _EMBEDDED_KEY_PEM

BUNDLE_NAMES = ["assets/iscope", "assets/iscope_64"]
SIG_LEN      = 128  # RSA-1024 PKCS1v15 signature trailer
BIN_RE       = re.compile(r"(?:^|/)Seestar_([0-9]+\.[0-9]+\.[0-9]+)\.bin$")
DEB_RE       = re.compile(r"\.deb$", re.IGNORECASE)
KO_RE        = re.compile(r"\.ko$", re.IGNORECASE)

# Filenames worth a dedicated version-history table in the report — the ones
# already named in docs/PI_SYSTEM.md and docs/ZWO_REMOTE_CONTROL.md. Every
# other file is still fully archived (see module docstring); this list only
# controls what gets a curated table instead of just living in the manifest.
TRACKED_BASENAMES = {
    "zwoair_imager", "zwoair_guider", "zwoair_updater", "zwoair_file_server",
    "AM_Test", "air_ble", "beeper", "flash_power_led", "exiv2",
    "crashpad_handler", "network.sh", "common.sh", "zwoair_daemon.sh",
    "write_wpa_conf.sh", "searchSSIDIndex.py", "old_log_mv.sh", "run_update_pack.sh",
}

MAX_DEB_NESTING = 3  # ar -> tar -> (in principle) a nested .deb; guards against surprises

_PUBLIC_KEY = serialization.load_pem_private_key(
    _EMBEDDED_KEY_PEM, password=None
).public_key()


# ── Bundle discovery ─────────────────────────────────────────────────────────

def find_firmware_bundles(xapk_path: Path) -> dict[str, bytes]:
    """
    Return {bundle_name: raw_bytes} for whichever of BUNDLE_NAMES are present
    anywhere inside the (X)APK. Searches every inner split APK, since which
    one holds asset_pack_0 has varied across releases.
    """
    import zipfile

    found = {}
    with zipfile.ZipFile(xapk_path) as outer:
        names   = outer.namelist()
        is_xapk = "manifest.json" in names and any(n.endswith(".apk") for n in names)
        apk_list = (
            [n for n in names if n.endswith(".apk") and "/" not in n]
            if is_xapk else [None]
        )

        for apk_entry in apk_list:
            inner = zipfile.ZipFile(io.BytesIO(outer.read(apk_entry))) if apk_entry else outer
            try:
                inner_names = set(inner.namelist())
                for bundle_name in BUNDLE_NAMES:
                    if bundle_name in inner_names and bundle_name not in found:
                        found[bundle_name] = inner.read(bundle_name)
            finally:
                if apk_entry:
                    inner.close()
    return found


# ── Bundle parsing ───────────────────────────────────────────────────────────

def split_signed_bundle(blob: bytes) -> tuple[bytes, bytes]:
    """(bz2_body, signature) — signature is the trailing 128 bytes."""
    return blob[:-SIG_LEN], blob[-SIG_LEN:]


def verify_signature(bz2_body: bytes, signature: bytes) -> bool:
    """
    Verify against the RSA-1024 key ZWO ships in libopenssllib.so (see
    pack.py) — confirms the bundle is well-formed and signed with the known
    key, not a guarantee of *authenticity* (that key is public knowledge,
    which is the whole vulnerability this toolkit exists to demonstrate).
    """
    try:
        _PUBLIC_KEY.verify(signature, bz2_body, padding.PKCS1v15(), hashes.SHA1())
        return True
    except InvalidSignature:
        return False


def open_tar(bz2_body: bytes) -> tarfile.TarFile:
    return tarfile.open(fileobj=io.BytesIO(bz2.decompress(bz2_body)))


# ── ar/.deb unpacking ────────────────────────────────────────────────────────

def parse_ar_archive(data: bytes) -> dict[str, bytes]:
    """
    Minimal pure-Python 'common' ar-format parser (no shelling out to `ar`,
    which may not be installed everywhere this runs). A .deb is an ar archive
    of debian-binary, control.tar.*, data.tar.* — we only need the last one.
    """
    if not data.startswith(b"!<arch>\n"):
        raise ValueError("not an ar archive (missing !<arch>\\n magic)")
    entries = {}
    pos = 8
    while pos < len(data):
        header = data[pos:pos + 60]
        if len(header) < 60:
            break
        name = header[0:16].decode("ascii").strip()
        size = int(header[48:58].decode("ascii").strip())
        pos += 60
        entries[name.rstrip("/")] = data[pos:pos + size]
        pos += size + (size & 1)  # entries are 2-byte aligned
    return entries


def decompress_tar_member(name: str, data: bytes) -> bytes:
    """Decompress a data.tar.{xz,gz,zst,bz2} / control.tar.* member to raw tar bytes."""
    lname = name.lower()
    if lname.endswith(".xz"):
        import lzma
        return lzma.decompress(data)
    if lname.endswith(".gz"):
        import gzip
        return gzip.decompress(data)
    if lname.endswith(".bz2"):
        return bz2.decompress(data)
    if lname.endswith(".zst"):
        import zstandard
        return zstandard.ZstdDecompressor().decompress(data)
    if lname.endswith(".tar"):
        return data
    raise ValueError(f"unrecognized data.tar compression: {name}")


def extract_deb_payload_tar(deb_bytes: bytes) -> tarfile.TarFile:
    """Given raw .deb bytes, return the opened data.tar.* payload as a TarFile."""
    ar_entries = parse_ar_archive(deb_bytes)
    data_name = next((n for n in ar_entries if n.startswith("data.tar")), None)
    if data_name is None:
        raise ValueError(f"no data.tar.* member in .deb (found: {list(ar_entries)})")
    tar_bytes = decompress_tar_member(data_name, ar_entries[data_name])
    return tarfile.open(fileobj=io.BytesIO(tar_bytes))


# ── Content-addressed blob store ────────────────────────────────────────────

def save_blob(data: bytes, sha256: str, blobs_dir: Path) -> Path:
    subdir = blobs_dir / sha256[:2]
    subdir.mkdir(parents=True, exist_ok=True)
    path = subdir / sha256
    if not path.exists():
        path.write_bytes(data)
    return path


# ── Recursive extraction ─────────────────────────────────────────────────────

def walk_tar(tf: tarfile.TarFile, container: str, blobs_dir: Path,
             manifest: list[dict], depth: int = 0) -> None:
    """
    Walk every regular file in tf, hash + store it in the blob store, and
    append a manifest entry. Recurses into any .deb found (ar -> data.tar.*)
    so its contents are archived the same way as a directly-packed file.
    """
    for member in tf.getmembers():
        if not member.isfile():
            continue
        data = tf.extractfile(member).read()
        sha256 = hashlib.sha256(data).hexdigest()
        md5    = hashlib.md5(data).hexdigest()
        save_blob(data, sha256, blobs_dir)
        manifest.append({
            "path":      member.name,
            "container": container,
            "size":      len(data),
            "mtime":     datetime.fromtimestamp(member.mtime, tz=timezone.utc).isoformat(),
            "mode":      oct(member.mode),
            "sha256":    sha256,
            "md5":       md5,
        })

        if DEB_RE.search(member.name) and depth < MAX_DEB_NESTING:
            try:
                with extract_deb_payload_tar(data) as nested_tf:
                    walk_tar(nested_tf, f"{container}!{member.name}", blobs_dir,
                             manifest, depth=depth + 1)
            except Exception as exc:
                manifest.append({
                    "path": member.name, "container": container,
                    "deb_unpack_error": str(exc),
                })


def process_bundle(blob: bytes, blobs_dir: Path) -> dict:
    bz2_body, signature = split_signed_bundle(blob)
    valid = verify_signature(bz2_body, signature)
    manifest: list[dict] = []
    try:
        with open_tar(bz2_body) as tf:
            walk_tar(tf, container="", blobs_dir=blobs_dir, manifest=manifest)
        esp32_bins = [
            {**e, "firmware_version": m.group(1)}
            for e in manifest if (m := BIN_RE.search(e["path"]))
        ]
        return {
            "raw_size":         len(blob),
            "signature_valid":  valid,
            "sha1_signed_body": hashlib.sha1(bz2_body).hexdigest(),
            "file_count":       len(manifest),
            "esp32_bins":       esp32_bins,
            "manifest":         manifest,
        }
    except Exception as exc:
        return {
            "raw_size":        len(blob),
            "signature_valid": valid,
            "unpack_error":    str(exc),
        }


def save_esp32_bin_copies(bundle_results: dict[str, dict], blobs_dir: Path, bins_dir: Path) -> None:
    """Convenience copies of ESP32 .bin files at firmware/bins/, alongside the
    general blob store, matching the layout the rest of this repo expects."""
    bins_dir.mkdir(parents=True, exist_ok=True)
    for result in bundle_results.values():
        for b in result.get("esp32_bins", []):
            dest = bins_dir / f"Seestar_{b['firmware_version']}_{b['sha256'][:12]}.bin"
            if not dest.exists():
                dest.write_bytes((blobs_dir / b["sha256"][:2] / b["sha256"]).read_bytes())


# ── Core scan cycle ────────────────────────────────────────────────────────────

def run_cycle(args, dl_dir: Path, inv_path: Path, output_dir: Path) -> dict:
    inventory    = load_inventory(inv_path)
    fw_dir       = output_dir
    blobs_dir    = fw_dir / "blobs"
    bins_dir     = fw_dir / "bins"
    manifest_dir = fw_dir / "manifests"

    versions = fetch_versions()
    print(f"API returned {len(versions)} version(s): "
          f"{', '.join(v['version'] for v in versions)}\n")

    for item in versions:
        ver, url = item["version"], item["download_url"]

        already_done = ver in inventory and inventory[ver].get("scanned") and not args.rescan
        if already_done:
            print(f"[{ver}] already scanned — skipping (use --rescan to force)")
            continue

        print(f"\n[{ver}]  {url}")
        inventory.setdefault(ver, {})
        inventory[ver].update({"version": ver, "download_url": url})

        if args.skip_download:
            xapk_path = dl_dir / f"Seestar_{ver}_APKPure.xapk"
            if not xapk_path.exists():
                print("  Not on disk, skipping (--skip-download is set)")
                continue
        else:
            try:
                xapk_path = download_xapk(ver, url, dl_dir)
            except Exception as exc:
                print(f"  Download failed: {exc}")
                inventory[ver]["download_error"] = str(exc)
                save_inventory(inventory, inv_path)
                continue

        print("  Locating firmware bundles...")
        try:
            bundles = find_firmware_bundles(xapk_path)
        except Exception as exc:
            print(f"  Bundle discovery failed: {exc}")
            inventory[ver]["scan_error"] = str(exc)
            save_inventory(inventory, inv_path)
            if not args.keep_xapk:
                xapk_path.unlink(missing_ok=True)
            continue

        if not bundles:
            print("  No iscope/iscope_64 bundle found in this version")
            inventory[ver].update({"bundles": {}, "scanned": True,
                                    "scanned_at": datetime.now(timezone.utc).isoformat()})
            inventory[ver].pop("scan_error", None)
            save_inventory(inventory, inv_path)
            if not args.keep_xapk:
                xapk_path.unlink(missing_ok=True)
            continue

        bundle_results = {}
        full_manifest  = {}
        for bundle_name, blob in bundles.items():
            print(f"  Scanning {bundle_name} ({len(blob):,} bytes)...")
            result = process_bundle(blob, blobs_dir)
            manifest = result.pop("manifest", [])
            full_manifest[bundle_name] = manifest
            bundle_results[bundle_name] = result
            for b in result.get("esp32_bins", []):
                sig_note = "signed OK" if result["signature_valid"] else "SIGNATURE INVALID"
                print(f"    -> ESP32 firmware v{b['firmware_version']}  "
                      f"({b['size']:,} bytes, {sig_note})")
            if err := result.get("unpack_error"):
                print(f"    unpack failed: {err}")
            else:
                print(f"    {result['file_count']} file(s) archived to blob store")

        save_esp32_bin_copies(bundle_results, blobs_dir, bins_dir)

        manifest_dir.mkdir(parents=True, exist_ok=True)
        (manifest_dir / f"{ver}.json").write_text(json.dumps(full_manifest, indent=2))

        inventory[ver].update({
            "xapk_size":  xapk_path.stat().st_size,
            "bundles":    bundle_results,
            "scanned":    True,
            "scanned_at": datetime.now(timezone.utc).isoformat(),
        })
        inventory[ver].pop("scan_error", None)
        save_inventory(inventory, inv_path)

        if not args.keep_xapk:
            xapk_path.unlink(missing_ok=True)
            print(f"  Deleted {xapk_path.name}")

    print(f"\nWriting outputs to {fw_dir}/")
    write_outputs(inventory, output_dir, manifest_dir)
    print_summary(inventory, blobs_dir)
    return inventory


# ── Output writers ───────────────────────────────────────────────────────────

def write_metadata_json_all(inventory: dict, metadata_dir: Path) -> None:
    metadata_dir.mkdir(parents=True, exist_ok=True)
    for ver, entry in inventory.items():
        (metadata_dir / f"{ver}.json").write_text(json.dumps(entry, indent=2))


def firmware_versions_seen(entry: dict) -> list[str]:
    versions = []
    for bundle in (entry.get("bundles") or {}).values():
        for b in bundle.get("esp32_bins", []):
            if b["firmware_version"] not in versions:
                versions.append(b["firmware_version"])
    return versions


def load_manifest(ver: str, manifest_dir: Path) -> dict:
    path = manifest_dir / f"{ver}.json"
    return json.loads(path.read_text()) if path.exists() else {}


def tracked_binary_history(inventory: dict, manifest_dir: Path) -> dict[str, dict]:
    """
    {basename: {sha256: {"first_app_version": ver, "app_versions": [...]}}}
    for every name in TRACKED_BASENAMES, built by scanning each version's
    manifest (any container/path — nested inside a .deb or not).
    """
    history: dict[str, dict] = {}
    for ver in sorted(inventory, key=_ver_sort_key):
        full_manifest = load_manifest(ver, manifest_dir)
        for entries in full_manifest.values():
            for e in entries:
                if "sha256" not in e:
                    continue
                basename = e["path"].rsplit("/", 1)[-1]
                if basename not in TRACKED_BASENAMES:
                    continue
                per_binary = history.setdefault(basename, {})
                rec = per_binary.setdefault(
                    e["sha256"], {"first_app_version": ver, "app_versions": [], "size": e["size"]}
                )
                if ver not in rec["app_versions"]:
                    rec["app_versions"].append(ver)
    return history


def write_outputs(inventory: dict, output_dir: Path, manifest_dir: Path) -> None:
    write_metadata_json_all(inventory, output_dir / "metadata")
    write_markdown_report(inventory, output_dir / "README.md", manifest_dir)


def write_markdown_report(inventory: dict, report_path: Path, manifest_dir: Path) -> None:
    now = datetime.now(timezone.utc).isoformat()
    sorted_versions = sorted(inventory, key=_ver_sort_key)

    fw_first_seen: dict[str, dict] = {}
    for ver in sorted_versions:
        for fwv in firmware_versions_seen(inventory[ver]):
            fw_first_seen.setdefault(fwv, {"first_app_version": ver, "app_versions": []})
            fw_first_seen[fwv]["app_versions"].append(ver)

    def fw_ver_key(v):
        try:
            return [int(x) for x in v.split(".")]
        except ValueError:
            return [0]

    lines = [
        "# Seestar Firmware Version History",
        "",
        f"_Generated: {now}_",
        "",
        "Reconstructed from the `assets/iscope` / `assets/iscope_64` signed firmware",
        "bundles embedded in every historical Seestar Android app release "
        "(APKPure). Every file in every bundle — including inside nested "
        "`.deb` payloads — is archived in `blobs/`, content-addressed and "
        "deduplicated. See `seestar_shell/firmware.py`.",
        "",
        "---",
        "",
        "## ESP32 mount-firmware timeline (deduplicated)",
        "",
        "| Firmware version | First seen in app version | Seen in app version(s) |",
        "|---|---|---|",
    ]
    for fwv in sorted(fw_first_seen, key=fw_ver_key):
        info = fw_first_seen[fwv]
        lines.append(f"| {fwv} | {info['first_app_version']} | {', '.join(info['app_versions'])} |")

    lines += [
        "",
        "---",
        "",
        "## Tracked Pi-side binaries (deduplicated by content hash)",
        "",
        "Every version-over-version change of the files already named in "
        "`docs/PI_SYSTEM.md` / `docs/ZWO_REMOTE_CONTROL.md`. Full path for any "
        "given hash is in `manifests/<app version>.json`; the raw bytes are "
        "in `blobs/<sha256[:2]>/<sha256>`.",
        "",
    ]
    history = tracked_binary_history(inventory, manifest_dir)
    for basename in sorted(history):
        lines.append(f"### `{basename}`")
        lines.append("")
        lines.append("| First seen in | Size | SHA-256 | Seen in app version(s) |")
        lines.append("|---|---|---|---|")
        by_first_seen = sorted(history[basename].items(),
                                key=lambda kv: _ver_sort_key(kv[1]["first_app_version"]))
        for sha256, rec in by_first_seen:
            lines.append(f"| {rec['first_app_version']} | {rec['size']:,} | "
                         f"`{sha256[:16]}` | {', '.join(rec['app_versions'])} |")
        lines.append("")

    lines += [
        "---",
        "",
        "## Per-app-version detail",
        "",
        "| App version | Bundles found | Firmware version(s) | Files archived | Signature | Status |",
        "|---|---|---|---|---|---|",
    ]
    for ver in sorted_versions:
        entry   = inventory[ver]
        bundles = entry.get("bundles") or {}
        bnames  = ", ".join(bundles) or "none"
        fws     = ", ".join(firmware_versions_seen(entry)) or "—"
        counts  = ", ".join(str(b.get("file_count", "?")) for b in bundles.values()) or "—"
        sigs    = [b.get("signature_valid") for b in bundles.values() if "signature_valid" in b]
        sig_str = "valid" if sigs and all(sigs) else ("INVALID" if sigs else "—")
        if "download_error" in entry:
            status = "download error"
        elif "scan_error" in entry:
            status = "scan error"
        elif not entry.get("scanned"):
            status = "not scanned"
        else:
            status = "ok"
        lines.append(f"| {ver} | {bnames} | {fws} | {counts} | {sig_str} | {status} |")

    lines += ["", "---", "", "## Notes", ""]
    lines.append(
        "- Signature verification is against the RSA-1024 key ZWO ships in "
        "`libopenssllib.so` (see `pack.py`) — this confirms the bundle is "
        "well-formed and signed with that (compromised, publicly-known) key, "
        "not that it's untampered-with by a third party."
    )
    lines.append(
        "- `mtime` in each per-version manifest is the tar entry's embedded "
        "timestamp — meaningful (a real build date) in older bundles, but some "
        "newer releases stamp every tar entry with the packaging time instead."
    )
    lines.append(
        "- `container` in a manifest entry is empty for a file packed directly "
        "in the bundle, or `<path/to/foo.deb>` (possibly chained) if it came "
        "from inside a nested `.deb`'s data.tar.*."
    )
    lines.append(
        "- Kernel modules (`.ko`), NPU runtime libraries, camera calibration "
        "data, and everything else in each bundle are archived in `blobs/` and "
        "listed in `manifests/<version>.json` even though they don't get a "
        "dedicated table here — this report only curates the binaries this "
        "project has existing RE narrative around."
    )

    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text("\n".join(lines) + "\n")
    print(f"  Report written -> {report_path}")


def print_summary(inventory: dict, blobs_dir: Path) -> None:
    fw_versions = set()
    for entry in inventory.values():
        fw_versions.update(firmware_versions_seen(entry))
    blob_count = sum(1 for _ in blobs_dir.glob("*/*")) if blobs_dir.exists() else 0
    blob_bytes = sum(p.stat().st_size for p in blobs_dir.glob("*/*")) if blobs_dir.exists() else 0
    print(f"\n{'-'*70}")
    print(f"  {len(inventory)} app version(s) scanned")
    print(f"  {len(fw_versions)} distinct ESP32 firmware version(s) recovered: "
          f"{', '.join(sorted(fw_versions, key=lambda v: [int(x) for x in v.split('.')]))}")
    print(f"  {blob_count} unique file(s) in blob store, {blob_bytes / 1_048_576:.1f} MB total")
    print(f"{'-'*70}")


# ── Subcommand wiring ──────────────────────────────────────────────────────────

def add_subparser(sub):
    p = sub.add_parser(
        "firmware",
        help="Reconstruct historical firmware (ESP32 + full Pi-side system) from every Seestar APK release",
    )
    p.add_argument("--download-dir",  default="apk_cache",
                   help="Directory for downloaded XAPKs (default: apk_cache)")
    p.add_argument("--output-dir",    default="firmware",
                   help="Output directory — everything lands directly here, no "
                        "'firmware/' subdir is appended (default: ./firmware)")
    p.add_argument("--inventory",     default=None,
                   help="Master inventory JSON file "
                        "(default: <output-dir>/fw_inventory.json)")
    p.add_argument("--skip-download", action="store_true",
                   help="Scan already-downloaded files only, skip fetching new ones")
    p.add_argument("--rescan",        action="store_true",
                   help="Re-scan app versions already in the inventory")
    p.add_argument("--keep-xapk",     action="store_true",
                   help="Don't delete the downloaded XAPK after scanning (large — ~1GB+ each)")
    p.set_defaults(func=run)


def run(args):
    dl_dir     = Path(args.download_dir)
    output_dir = Path(args.output_dir)
    inv_path   = Path(args.inventory) if args.inventory else output_dir / "fw_inventory.json"
    run_cycle(args, dl_dir, inv_path, output_dir)
