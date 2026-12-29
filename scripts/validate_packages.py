#!/usr/bin/env python3
"""Проверяет официальные Rust-пакеты YaJarvis по манифесту, ELF и лимитам архива."""

import glob
import json
import os
import re
import struct
import sys
import zipfile

ROOT = sys.argv[1] if len(sys.argv) > 1 else "."

OFFICIAL_IDS = {
    "chatgpt", "openai", "gemini", "grok", "elevenlabs", "homeassistant",
    "yandexhome", "smartlife", "xiaomi", "vpn", "youtube", "training", "vosk",
}
CATEGORIES = {
    "assistant", "home", "media", "info", "productivity", "dev", "fun", "system", "other",
}
ICONS = {
    "puzzle", "shield", "cloud", "wifi", "home", "bolt", "music", "radio", "mic", "speaker",
    "voice", "moon", "heart", "search", "tune", "link", "list", "refresh", "play", "done",
}
OFFICIAL_ZIPS = ("jarvis-plugin-arm64.zip", "jarvis-plugin-armv7.zip")


def norm_text(s: str) -> str:
    s = s.lower().replace("ё", "е")
    cleaned = "".join(ch if (ch.isalnum() or ch.isspace()) else " " for ch in s)
    return " ".join(cleaned.split())


def valid_id(s: str) -> bool:
    return isinstance(s, str) and re.fullmatch(r"[a-z0-9][a-z0-9-]{1,31}", s) is not None


def check_manifest(m: dict, expected_arch: str | None = None) -> None:
    assert isinstance(m, dict), "манифест должен быть объектом JSON"
    assert valid_id(m.get("id")), "invalid id"
    assert m["id"] not in OFFICIAL_IDS, f"id {m['id']} зарезервирован ядром"
    assert isinstance(m.get("name"), str) and m["name"].strip() and len(m["name"]) <= 120, "bad name"
    version = m.get("version")
    assert isinstance(version, str) and re.fullmatch(r"\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?", version), "version не SemVer"
    assert m.get("kind") == "rust", "этот валидатор предназначен для kind=rust"
    assert m.get("api") == 1, "api must be 1"
    assert m.get("category") in CATEGORIES, f"bad category {m.get('category')}"
    assert m.get("icon") in ICONS, f"icon {m.get('icon')} не встроенная иконка"

    arch = m.get("arch")
    assert arch in ("arm64", "armv7"), "по документации arch должен быть строго arm64 или armv7"
    if expected_arch is not None:
        assert arch == expected_arch, f"ожидался arch={expected_arch}, получен {arch}"

    provides = m.get("provides")
    assert isinstance(provides, list) and "vpn" not in provides, "provides vpn запрещён сторонним плагинам"
    assert isinstance(m.get("permissions"), list), "permissions должны быть списком"

    prefixes = m.get("command_prefixes", [])
    assert isinstance(prefixes, list) and len(prefixes) <= 32
    for p in prefixes:
        assert isinstance(p, str) and 0 < len(p) <= 64 and any(c.isalpha() for c in p) and p == norm_text(p), f"prefix not normalized: {p!r}"

    seen_keys = set()
    for s in m.get("settings", []):
        key = s.get("key", "")
        assert re.fullmatch(r"[a-zA-Z0-9_.-]{1,64}", key), f"bad setting key {key}"
        assert key not in seen_keys, f"duplicate setting key {key}"
        seen_keys.add(key)
        assert s.get("type") in ("text", "password", "bool", "number", "range", "select", "textarea"), f"bad setting type {s.get('type')}"

    actions = m.get("actions", [])
    assert isinstance(actions, list) and len(actions) <= 16
    aseen = set()
    for a in actions:
        assert valid_id(a.get("id", "")), f"bad action id {a}"
        assert a["id"] not in aseen, "duplicate action id"
        aseen.add(a["id"])
        assert isinstance(a.get("label"), str) and a["label"].strip() and len(a["label"]) <= 120

    main = m.get("main", "")
    assert isinstance(main, str) and main and "/" not in main and "\\" not in main and ".." not in main
    assert main not in ("data", "data.json", "plugin.json", ".")
    assert all(ch.isalnum() and ch.isascii() or ch in "-_." for ch in main)


def check_zip(path: str, expected_arch: str) -> None:
    size = os.path.getsize(path)
    assert size <= (24 << 20), f"{path}: архив больше 24 МБ"
    with zipfile.ZipFile(path) as z:
        names = z.namelist()
        assert len(names) == len(set(names)), f"{path}: дубликаты файлов в ZIP"
        assert "plugin.json" in names, f"{path}: нет plugin.json в корне"
        total = 0
        for info in z.infolist():
            n = info.filename
            if info.is_dir() or n.startswith("__MACOSX"):
                continue
            assert not n.startswith("/") and all(p not in ("", ".", "..") for p in n.split("/")), f"плохой путь {n}"
            mode = (info.external_attr >> 16) & 0o170000
            assert mode != 0o120000, f"симлинк запрещён: {n}"
            total += info.file_size
            assert total <= (48 << 20), "распакованный размер больше 48 МБ"
        raw = z.read("plugin.json")
        assert len(raw) <= 256 * 1024
        m = json.loads(raw.decode("utf-8"))
        check_manifest(m, expected_arch)
        main = m["main"]
        assert main in names, f"в архиве нет main={main}"
        elf = z.read(main)[:20]
        assert len(elf) == 20 and elf[:4] == b"\x7fELF" and elf[5] == 1, "main не ELF little-endian"
        if expected_arch == "arm64":
            assert elf[4] == 2 and struct.unpack("<H", elf[18:20])[0] == 183, "ELF не arm64 (нужен class=2, machine=183)"
        else:
            assert elf[4] == 1 and struct.unpack("<H", elf[18:20])[0] == 40, "ELF не armv7 (нужен class=1, machine=40)"
        print(f"OK {path}: id={m['id']} v={m['version']} arch={m['arch']} main={main} size={size / 1048576:.2f} MB")


if __name__ == "__main__":
    root_manifest = os.path.join(ROOT, "plugin.json")
    if os.path.exists(root_manifest):
        with open(root_manifest, encoding="utf-8") as f:
            check_manifest(json.load(f))

    missing = [fn for fn in OFFICIAL_ZIPS if not os.path.exists(os.path.join(ROOT, fn))]
    assert not missing, "не найдены официальные архивы: " + ", ".join(missing)
    extras = sorted(os.path.basename(p) for p in glob.glob(os.path.join(ROOT, "jarvis-plugin-*.zip")) if os.path.basename(p) not in OFFICIAL_ZIPS)
    assert not extras, "лишние архивы jarvis-plugin-*.zip: " + ", ".join(extras)

    check_zip(os.path.join(ROOT, "jarvis-plugin-arm64.zip"), "arm64")
    check_zip(os.path.join(ROOT, "jarvis-plugin-armv7.zip"), "armv7")
