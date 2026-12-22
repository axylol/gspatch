# @runtime Jython
# -*- coding: utf-8 -*-
import os

def joinFile(name):
    return os.path.dirname(os.path.abspath(__file__)) + "\\" + name

listing = currentProgram.getListing()
instructions = listing.getInstructions(True)

addresses = list()

for instruction in instructions:
    asm = str(instruction)
    if "GS" in asm:
        addresses.append("0x" + instruction.getAddress().toString())

addressesString = ", ".join(
    "\"" + address + "\""
    for address in addresses
)

file = open(joinFile("gspatch.toml"), "w")
file.write("version = 1\n")
file.write("addresses = [" + addressesString + "]\n")
file.close()