"""从给定素材生成一套合成瓶标。"""
import argparse
import os
from pathlib import Path
import time


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("material", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("delay_ms", type=int, nargs="?")
    args = parser.parse_args()
    if args.delay_ms is not None and not 0 < args.delay_ms <= 30_000:
        parser.error("子进程延迟应介于 1 和 30000 毫秒之间")
    with args.material.open(encoding="utf-8") as source:
        label = source.readline().rstrip("\n")
    if not label:
        raise SystemExit("素材没有可排版的文字")
    (args.output / "preview.txt").write_text(label + "\n", encoding="utf-8")
    (args.output / "layout.log").write_text("合成排版完成\n", encoding="utf-8")
    if args.delay_ms is not None:
        if os.fork():
            return
        time.sleep(args.delay_ms / 1000)
    (args.output / "label.txt").write_text(label + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
