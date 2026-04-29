import argparse

def main():
    parser = argparse.ArgumentParser(prog="datacloak")
    subparsers = parser.add_subparsers(dest="command")

    # mask 命令
    mask_parser = subparsers.add_parser("mask")
    mask_parser.add_argument("--input", required=True)
    mask_parser.add_argument("--output", required=True)

    args = parser.parse_args()

    if args.command == "mask":
        print(f"Masking {args.input} -> {args.output}")
