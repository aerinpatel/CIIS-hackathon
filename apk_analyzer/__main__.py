from __future__ import annotations

import sys
import json
from pathlib import Path
from .config import load_default_config
from .analyzers.static_analyzer import ApkAnalyzer


def main() -> int:
    if len(sys.argv) != 2:
        print("Usage: python -m apk_analyzer <file.apk>")
        return 1
    apk_path = Path(sys.argv[1])
    if not apk_path.exists():
        print(f"File not found: {apk_path}")
        return 1
    data = apk_path.read_bytes()
    analyzer = ApkAnalyzer(load_default_config())
    result = analyzer.analyze(data)
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())


