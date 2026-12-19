// Print the memory blocks with their permissions.
//@category Firmware

import ghidra.app.script.GhidraScript;
import ghidra.program.model.mem.MemoryBlock;

public class Blocks extends GhidraScript {
    @Override
    public void run() throws Exception {
        for (MemoryBlock b : currentProgram.getMemory().getBlocks()) {
            println(String.format("%-22s %s..%s r=%b w=%b x=%b init=%b", b.getName(),
                b.getStart(), b.getEnd(), b.isRead(), b.isWrite(), b.isExecute(),
                b.isInitialized()));
        }
    }
}
