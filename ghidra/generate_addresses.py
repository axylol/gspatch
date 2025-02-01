import os

listing = currentProgram.getListing()
instructions = listing.getInstructions(True)

def joinFile(name):
    return os.path.dirname(os.path.abspath(__file__)) + "\\" + name

file = open(joinFile("ghidra.h"), "w")

file.write("std::vector<uintptr_t> ADDRESSES = {")

for instruction in instructions:
    asm = str(instruction)
    if "GS" in asm:
        file.write("0x" + instruction.getAddress().toString() + ",")
      
file.write("};")
      
file.close()