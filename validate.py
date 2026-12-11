#!/usr/bin/env python3
import sys

from vault_dynamic_secret_validator.acceptance import main


if __name__ == "__main__":
    arguments = sys.argv[1:]
    known_commands = {"acceptance", "demo", "chaos", "benchmark", "-h", "--help"}
    if arguments and arguments[0] not in known_commands:
        arguments = ["acceptance", *arguments]
    raise SystemExit(main(arguments))
