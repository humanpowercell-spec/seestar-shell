"""
Downloads every historical Seestar APK version from APKPure and extracts the
signed firmware bundle(s) embedded in each one — the actual ESP32 mount
firmware plus the ASIAIR Debian package for both hardware generations.

Every APK version bundles `assets/iscope` (armhf, original RPi-based S30) and,
for newer releases, `assets/iscope_64` (aarch64, RK3x-based S30/S30 Pro)
inside `asset_pack_0.apk`. Both are firmware packages in the same format
`pack.py` produces: `bzip2(tar) || RSA-1024-PKCS1v15-SHA1 signature`. The
tar contains `others/Seestar_<version>.bin` (the ESP32 image) plus
`deb/asiair_*.deb` (the Pi-side software) and supporting kernel modules.

This lets us reconstruct the ESP32 firmware version history going back to
whatever APKPure retains (currently app v1.20.0 onward) — a source
`docs/FIRMWARE_UPDATES.md` and live device pulls can't reach on their own.

Produces:
  • fw_inventory.json            — master inventory, one record per app version
  • ./firmware/README.md         — narrative report: app version -> firmware version(s)
  • ./firmware/bins/             — deduplicated ESP32 .bin files (by content hash)
  • ./firmware/metadata/         — per-app-version JSON files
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

BUNDLE_NAMES  = ["assets/iscope", "assets/iscope_64"]
SIG_LEN       = 128  # RSA-1024 PKCS1v15 signature trailer
BIN_RE        = re.compile(r"(?:^|/)Seestar_([0-9]+\.[0-9]+\.[0-9]+)\.bin$")
DEB_RE        = re.compile(r"(?:^|/)([^/]+\.deb)$")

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


def _hash_member(tf: tarfile.TarFile, member: tarfile.TarInfo) -> tuple[str, str]:
    """Return (md5, sha256) of a tar member, streamed rather than loaded whole."""
    md5, sha256 = hashlib.md5(), hashlib.sha256()
    f = tf.extractfile(member)
    while chunk := f.read(1 << 20):
        md5.update(chunk)
        sha256.update(chunk)
    return md5.hexdigest(), sha256.hexdigest()


def scan_tar(tf: tarfile.TarFile) -> tuple[list[dict], list[dict]]:
    """Return (esp32_bins, asiair_debs) found in the tar, each as a dict of metadata."""
    bins, debs = [], []
    for member in tf.getmembers():
        if not member.isfile():
            continue
        if m := BIN_RE.search(member.name):
            md5, sha256 = _hash_member(tf, member)
            bins.append({
                "tar_path": member.name,
                "firmware_version": m.group(1),
                "size": member.size,
                "mtime": datetime.fromtimestamp(member.mtime, tz=timezone.utc).isoformat(),
                "md5": md5,
                "sha256": sha256,
            })
        elif m := DEB_RE.search(member.name):
            md5, sha256 = _hash_member(tf, member)
            debs.append({
                "tar_path": member.name,
                "size": member.size,
                "mtime": datetime.fromtimestamp(member.mtime, tz=timezone.utc).isoformat(),
                "md5": md5,
                "sha256": sha256,
            })
    return bins, debs


def process_bundle(blob: bytes) -> dict:
    bz2_body, signature = split_signed_bundle(blob)
    valid = verify_signature(bz2_body, signature)
    try:
        with open_tar(bz2_body) as tf:
            bins, debs = scan_tar(tf)
        return {
            "raw_size":         len(blob),
            "signature_valid":  valid,
            "sha1_signed_body": hashlib.sha1(bz2_body).hexdigest(),
            "esp32_bins":       bins,
            "asiair_debs":      debs,
        }
    except Exception as exc:
        return {
            "raw_size":        len(blob),
            "signature_valid": valid,
            "unpack_error":    str(exc),
        }


# ── Bin archive ──────────────────────────────────────────────────────────────

def save_bin(tf_bytes: bytes, firmware_version: str, sha256: str, bins_dir: Path) -> Path:
    bins_dir.mkdir(parents=True, exist_ok=True)
    path = bins_dir / f"Seestar_{firmware_version}_{sha256[:12]}.bin"
    if not path.exists():
        path.write_bytes(tf_bytes)
    return path


def extract_and_save_bins(xapk_path: Path, bundles: dict[str, bytes],
                           bundle_results: dict[str, dict], bins_dir: Path) -> None:
    """Re-open each bundle's tar to pull out the actual bin bytes for saving —
    scan_tar() only hashes to avoid holding every member in memory at once."""
    for bundle_name, blob in bundles.items():
        result = bundle_results.get(bundle_name, {})
        wanted = {b["sha256"]: b["firmware_version"] for b in result.get("esp32_bins", [])}
        if not wanted:
            continue
        bz2_body, _ = split_signed_bundle(blob)
        with open_tar(bz2_body) as tf:
            for member in tf.getmembers():
                if not (m := BIN_RE.search(member.name)):
                    continue
                data = tf.extractfile(member).read()
                sha256 = hashlib.sha256(data).hexdigest()
                if sha256 in wanted:
                    save_bin(data, wanted[sha256], sha256, bins_dir)


# ── Core scan cycle ────────────────────────────────────────────────────────────

def run_cycle(args, dl_dir: Path, inv_path: Path, output_dir: Path) -> dict:
    inventory = load_inventory(inv_path)
    bins_dir  = output_dir / "firmware" / "bins"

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
        for bundle_name, blob in bundles.items():
            print(f"  Scanning {bundle_name} ({len(blob):,} bytes)...")
            result = process_bundle(blob)
            bundle_results[bundle_name] = result
            for b in result.get("esp32_bins", []):
                sig_note = "signed OK" if result["signature_valid"] else "SIGNATURE INVALID"
                print(f"    -> ESP32 firmware v{b['firmware_version']}  "
                      f"({b['size']:,} bytes, {sig_note})")
            if err := result.get("unpack_error"):
                print(f"    unpack failed: {err}")

        extract_and_save_bins(xapk_path, bundles, bundle_results, bins_dir)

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

    print(f"\nWriting outputs to {output_dir}/firmware/")
    write_outputs(inventory, output_dir)
    print_summary(inventory)
    return inventory


# ── Output writers ───────────────────────────────────────────────────────────

def write_metadata_json(ver: str, entry: dict, metadata_dir: Path) -> None:
    metadata_dir.mkdir(parents=True, exist_ok=True)
    (metadata_dir / f"{ver}.json").write_text(json.dumps(entry, indent=2))


def firmware_versions_seen(entry: dict) -> list[str]:
    versions = []
    for bundle in (entry.get("bundles") or {}).values():
        for b in bundle.get("esp32_bins", []):
            if b["firmware_version"] not in versions:
                versions.append(b["firmware_version"])
    return versions


def write_outputs(inventory: dict, output_dir: Path) -> None:
    fw_dir = output_dir / "firmware"
    write_metadata_json_all(inventory, fw_dir / "metadata")
    write_markdown_report(inventory, fw_dir / "README.md")


def write_metadata_json_all(inventory: dict, metadata_dir: Path) -> None:
    for ver, entry in inventory.items():
        write_metadata_json(ver, entry, metadata_dir)


def write_markdown_report(inventory: dict, report_path: Path) -> None:
    now = datetime.now(timezone.utc).isoformat()
    sorted_versions = sorted(inventory, key=_ver_sort_key)

    # Deduped ESP32 firmware timeline: first app version each was seen in.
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
        "(APKPure). See `seestar_shell/firmware.py`.",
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
        apps = ", ".join(info["app_versions"])
        lines.append(f"| {fwv} | {info['first_app_version']} | {apps} |")

    lines += [
        "",
        "---",
        "",
        "## Per-app-version detail",
        "",
        "| App version | Bundles found | Firmware version(s) | Signature | Status |",
        "|---|---|---|---|---|",
    ]
    for ver in sorted_versions:
        entry = inventory[ver]
        bundles = entry.get("bundles") or {}
        bnames  = ", ".join(bundles) or "none"
        fws     = ", ".join(firmware_versions_seen(entry)) or "—"
        sigs = [b.get("signature_valid") for b in bundles.values() if "signature_valid" in b]
        sig_str = "valid" if sigs and all(sigs) else ("INVALID" if sigs else "—")
        if "download_error" in entry:
            status = "download error"
        elif "scan_error" in entry:
            status = "scan error"
        elif not entry.get("scanned"):
            status = "not scanned"
        else:
            status = "ok"
        lines.append(f"| {ver} | {bnames} | {fws} | {sig_str} | {status} |")

    lines += ["", "---", "", "## Notes", ""]
    lines.append(
        "- Signature verification is against the RSA-1024 key ZWO ships in "
        "`libopenssllib.so` (see `pack.py`) — this confirms the bundle is "
        "well-formed and signed with that (compromised, publicly-known) key, "
        "not that it's untampered-with by a third party."
    )
    lines.append(
        "- `mtime` on the extracted `.bin` in each per-version metadata file is "
        "the tar entry's embedded timestamp — meaningful (a real build date) in "
        "older bundles, but some newer releases stamp every tar entry with the "
        "packaging time instead. Cross-check before treating it as a release date."
    )
    lines.append(
        "- Multiple app versions commonly bundle the *same* ESP32 firmware "
        "unchanged — the ESP32 firmware doesn't rev on every app release. "
        "The deduplicated timeline above is the actual firmware history; the "
        "per-app-version table is provenance."
    )

    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text("\n".join(lines) + "\n")
    print(f"  Report written -> {report_path}")


def print_summary(inventory: dict) -> None:
    fw_versions = set()
    for entry in inventory.values():
        fw_versions.update(firmware_versions_seen(entry))
    print(f"\n{'-'*70}")
    print(f"  {len(inventory)} app version(s) scanned")
    print(f"  {len(fw_versions)} distinct ESP32 firmware version(s) recovered: "
          f"{', '.join(sorted(fw_versions, key=lambda v: [int(x) for x in v.split('.')]))}")
    print(f"{'-'*70}")


# ── Subcommand wiring ──────────────────────────────────────────────────────────

def add_subparser(sub):
    p = sub.add_parser(
        "firmware",
        help="Reconstruct historical ESP32 firmware versions from every Seestar APK release",
    )
    p.add_argument("--download-dir",  default="apk_cache",
                   help="Directory for downloaded XAPKs (default: apk_cache)")
    p.add_argument("--output-dir",    default=".",
                   help="Output directory for firmware/ (default: .)")
    p.add_argument("--inventory",     default="firmware/fw_inventory.json",
                   help="Master inventory JSON file (default: firmware/fw_inventory.json)")
    p.add_argument("--skip-download", action="store_true",
                   help="Scan already-downloaded files only, skip fetching new ones")
    p.add_argument("--rescan",        action="store_true",
                   help="Re-scan app versions already in the inventory")
    p.add_argument("--keep-xapk",     action="store_true",
                   help="Don't delete the downloaded XAPK after scanning (large — ~1GB+ each)")
    p.set_defaults(func=run)


def run(args):
    dl_dir     = Path(args.download_dir)
    inv_path   = Path(args.inventory)
    output_dir = Path(args.output_dir)
    run_cycle(args, dl_dir, inv_path, output_dir)
