#!/usr/bin/env python3
"""Static unpacker for AndroidDexEncrypt."""

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path


def find_build_tool(name: str) -> str:
    if found := shutil.which(name):
        return found

    sdk_candidates = [
        os.environ.get("ANDROID_HOME"),
        os.environ.get("ANDROID_SDK_ROOT"),
        str(Path.home() / "Android" / "Sdk"),
        str(Path.home() / "Library" / "Android" / "sdk"),
        str(Path(os.environ.get("LOCALAPPDATA", "")) / "Android" / "Sdk"),
    ]
    for sdk in sdk_candidates:
        if not sdk:
            continue
        bt_root = Path(sdk) / "build-tools"
        if not bt_root.is_dir():
            continue
        for version_dir in sorted(bt_root.iterdir(), reverse=True):
            for ext in ("", ".exe", ".bat"):
                candidate = version_dir / f"{name}{ext}"
                if candidate.is_file():
                    return str(candidate)

    sys.exit(f"[-] Tool '{name}' not found in PATH or Android SDK build-tools.")


def ensure_keystore(ks_path: Path, ks_pass: str, key_alias: str) -> Path:
    if ks_path.is_file():
        return ks_path
    ks_path.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run([
        "keytool", "-genkeypair", "-v",
        "-keystore", str(ks_path),
        "-storepass", ks_pass,
        "-keypass", ks_pass,
        "-alias", key_alias,
        "-keyalg", "RSA", "-keysize", "2048", "-validity", "10000",
        "-dname", "CN=Android Debug,O=Android,C=US",
    ], check=True)
    return ks_path


def decrypt_dex(enc_bytes: bytes, key: int | None) -> tuple[bytes, int]:
    if not enc_bytes:
        sys.exit("[-] Encrypted DEX asset is empty.")
    xor_key = (enc_bytes[0] ^ ord("d")) if key is None else key
    raw_dex = bytes(b ^ xor_key for b in enc_bytes)
    if raw_dex[:4] != b"dex\n":
        sys.exit(f"[-] Decryption failed with XOR key 0x{xor_key:02x} (header: {raw_dex[:8]!r})")
    return raw_dex, xor_key


def unpack(
    input_apk: Path,
    output_apk: Path,
    xor_key: int | None,
    keystore: Path,
    ks_pass: str,
    key_alias: str,
    no_sign: bool,
) -> None:
    apktool = shutil.which("apktool") or sys.exit("[-] 'apktool' not found in PATH.")
    aapt2 = find_build_tool("aapt2")
    zipalign = find_build_tool("zipalign")
    apksigner = None if no_sign else find_build_tool("apksigner")

    with tempfile.TemporaryDirectory(prefix="dexencrypt_unpack_") as tmp:
        work = Path(tmp)
        apk_dir = work / "apk"
        repack = work / "repack.apk"
        aligned = work / "aligned.apk"

        subprocess.run([apktool, "d", "-s", "-f", str(input_apk), "-o", str(apk_dir)], check=True)

        enc_path = next(
            (apk_dir / "assets" / name for name in ("dex.encypted", "dex.encrypted")
             if (apk_dir / "assets" / name).is_file()),
            None,
        )
        if enc_path is None:
            sys.exit("[-] Encrypted DEX not found in assets/ (expected dex.encypted).")

        raw_dex, used_key = decrypt_dex(enc_path.read_bytes(), xor_key)
        print(f"[+] Decrypted {enc_path.name} ({len(raw_dex)} bytes, XOR 0x{used_key:02x})")
        (apk_dir / "classes.dex").write_bytes(raw_dex)
        enc_path.unlink()

        manifest = apk_dir / "AndroidManifest.xml"
        ns = "http://schemas.android.com/apk/res/android"
        ET.register_namespace("android", ns)
        tree = ET.parse(manifest)
        app = tree.getroot().find("application")

        orig_app = ""
        for meta in list(app.findall("meta-data")):
            if meta.get(f"{{{ns}}}name") == "dexlib.application":
                orig_app = meta.get(f"{{{ns}}}value", "")
                app.remove(meta)

        if orig_app:
            app.set(f"{{{ns}}}name", orig_app)
        else:
            app.attrib.pop(f"{{{ns}}}name", None)
        tree.write(manifest, encoding="utf-8", xml_declaration=True)

        subprocess.run([apktool, "b", "--use-aapt2", "-a", aapt2, str(apk_dir), "-o", str(repack)], check=True)
        subprocess.run([zipalign, "-f", "4", str(repack), str(aligned)], check=True)

        if no_sign:
            shutil.copy2(aligned, output_apk)
        else:
            ks = ensure_keystore(keystore, ks_pass, key_alias)
            subprocess.run([
                apksigner, "sign",
                "--ks", str(ks),
                "--ks-pass", f"pass:{ks_pass}",
                "--key-pass", f"pass:{ks_pass}",
                "--ks-key-alias", key_alias,
                "--out", str(output_apk),
                str(aligned),
            ], check=True)

    print(f"[OK] Unpacked APK: {output_apk}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Static unpacker for AndroidDexEncrypt")
    parser.add_argument("input", type=Path, help="Packed APK path")
    parser.add_argument("output", nargs="?", type=Path, help="Output APK path")
    parser.add_argument("--key", type=lambda x: int(x, 0), default=None, help="Override 1-byte XOR key (auto-detected by default)")
    parser.add_argument("--ks", type=Path, default=Path.home() / ".android" / "debug.keystore", help="Keystore path")
    parser.add_argument("--ks-pass", default="android", help="Keystore/key password (default: android)")
    parser.add_argument("--key-alias", default="androiddebugkey", help="Key alias (default: androiddebugkey)")
    parser.add_argument("--no-sign", action="store_true", help="Skip APK signing")
    args = parser.parse_args()

    inp = args.input.resolve()
    if not inp.is_file():
        sys.exit(f"[-] Input APK not found: {inp}")
    out = args.output.resolve() if args.output else inp.with_name(f"{inp.stem}-unpacked.apk")

    unpack(inp, out, args.key, args.ks, args.ks_pass, args.key_alias, args.no_sign)


if __name__ == "__main__":
    main()
