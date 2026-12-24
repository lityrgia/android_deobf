#!/usr/bin/env python3
"""Static unpacker for AndroidDexEncrypt."""

import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

SDK = Path("/home/nixtar/Android/Sdk/build-tools/36.0.0")
KEYSTORE = "/home/nixtar/Apps/android/protectors/01-AndroidDexEncrypt/TestKeyStore.jks"
XOR_KEY = 0x55


def unpack(input_apk: Path, output_apk: Path) -> None:
    work = input_apk.parent / "_static_unpack_work"
    apk_dir = work / "apk"
    repack = work / "repack.apk"
    aligned = work / "aligned.apk"
    shutil.rmtree(work, ignore_errors=True)

    subprocess.run(["apktool", "d", "-s", "-f", str(input_apk), "-o", str(apk_dir)], check=True)

    enc_path = apk_dir / "assets" / "dex.encypted"
    raw_dex = bytes(b ^ XOR_KEY for b in enc_path.read_bytes())
    assert raw_dex[:4] == b"dex\n", f"Bad DEX magic: {raw_dex[:8]!r}"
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

    subprocess.run(["apktool", "b", "--use-aapt2", "-a", str(SDK / "aapt2"), str(apk_dir), "-o", str(repack)], check=True)
    subprocess.run([str(SDK / "zipalign"), "-f", "4", str(repack), str(aligned)], check=True)
    subprocess.run([
        str(SDK / "apksigner"), "sign",
        "--ks", KEYSTORE, "--ks-pass", "pass:12345678", "--key-pass", "pass:12345678", "--ks-key-alias", "12345678",
        "--out", str(output_apk), str(aligned),
    ], check=True)

    shutil.rmtree(work, ignore_errors=True)
    print(f"[OK] Unpacked APK: {output_apk}")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(f"Usage: {sys.argv[0]} <packed.apk> [output.apk]")
    inp = Path(sys.argv[1]).resolve()
    out = Path(sys.argv[2]).resolve() if len(sys.argv) > 2 else inp.with_name(f"{inp.stem}-unpacked.apk")
    unpack(inp, out)
