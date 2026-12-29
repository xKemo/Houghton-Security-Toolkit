"""
Shared banner and colors for the Houghton Security Toolkit.
Author: Dyllon Houghton
"""
import os

AUTHOR = "Dyllon Houghton"
VERSION = "1.0"

os.system("")  # turns on colors in older Windows terminals

ORANGE = "\033[38;5;208m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
RED = "\033[91m"
DIM = "\033[2m"
RESET = "\033[0m"

# plain characters only, so it looks the same in any terminal, including over SSH
LOGO = """
  ##  ##   ####   ##  ##   #####  ##  ##  ######   ####   ##  ##
  ##  ##  ##  ##  ##  ##  ##      ##  ##    ##    ##  ##  ### ##
  ######  ##  ##  ##  ##  ## ###  ######    ##    ##  ##  ######
  ##  ##  ##  ##  ##  ##  ##  ##  ##  ##    ##    ##  ##  ## ###
  ##  ##   ####    ####    #####  ##  ##    ##     ####   ##  ##
"""

def banner(tool_name):
    line = "=" * 66
    print(f"{ORANGE}{line}{LOGO}")
    print(f"  SECURITY TOOLKIT v{VERSION}  |  {tool_name}")
    print(f"{line}{RESET}")
    print(f"{DIM}  Built by {AUTHOR}{RESET}\n")
