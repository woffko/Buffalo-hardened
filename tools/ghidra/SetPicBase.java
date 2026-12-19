// Tell the analysis that register r9 always holds the GOT address, so loads
// through the GOT resolve to the strings and globals they point at.
//
// Script argument: GOT address in hex. Run as a pre-script.
//@category Firmware

import java.math.BigInteger;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.lang.Register;
import ghidra.program.model.mem.MemoryBlock;

public class SetPicBase extends GhidraScript {
    @Override
    public void run() throws Exception {
        BigInteger got = new BigInteger(getScriptArgs()[0], 16);
        Register r9 = currentProgram.getRegister("r9");
        for (MemoryBlock block : currentProgram.getMemory().getBlocks()) {
            if (block.isExecute() && block.isInitialized()) {
                currentProgram.getProgramContext()
                    .setValue(r9, block.getStart(), block.getEnd(), got);
                println("r9 = 0x" + got.toString(16) + " over " + block.getName());
            }
        }
    }
}
