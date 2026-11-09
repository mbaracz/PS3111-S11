// Count the functions and the memory size of the loaded image.
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;

public class ListFuncs extends GhidraScript {

    private static final long LOAD_BASE = 0x60000400L;

    @Override
    public void run() throws Exception {
        createFunction(toAddr(LOAD_BASE), "entry");
        analyzeAll(currentProgram);
        int functionCount = 0;
        for (Function ignored : currentProgram.getFunctionManager().getFunctions(true)) {
            functionCount++;
        }
        println("functions: " + functionCount + "  memory: " + currentProgram.getMemory().getSize());
    }
}
