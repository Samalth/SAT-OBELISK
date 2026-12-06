import sys

if __name__ == "__main__":
    from obelisk.cli import command_names
    if len(sys.argv) > 1 and sys.argv[1] in command_names():
        from obelisk.cli import main as cli_main
        cli_main()
    else:
        from obelisk.gui import main
        main()
