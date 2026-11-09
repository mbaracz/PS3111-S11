// Decompile all functions of a raw image to a file (args: output path, load base).
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;

import java.io.IOException;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;

public class DumpXtensa extends GhidraScript {

    private static final int TIMEOUT_SECONDS = 45;

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 2) {
            throw new IllegalArgumentException("usage: DumpXtensa.java <output path> <load base>");
        }
        long loadBase = Long.decode(args[1]);
        createFunction(toAddr(loadBase), "entry");
        analyzeAll(currentProgram);
        DecompInterface decompiler = new DecompInterface();
        try (PrintWriter out = new PrintWriter(args[0], StandardCharsets.UTF_8)) {
            if (!decompiler.openProgram(currentProgram)) {
                throw new IllegalStateException("decompiler did not start: " + decompiler.getLastMessage());
            }
            for (Function function : currentProgram.getFunctionManager().getFunctions(true)) {
                DecompileResults result = decompiler.decompileFunction(function, TIMEOUT_SECONDS, monitor);
                out.println("// === " + function.getName() + " @ " + function.getEntryPoint());
                out.println(result.decompileCompleted() ? result.getDecompiledFunction().getC() : "// FAIL");
            }
            if (out.checkError()) {
                throw new IOException("write failed: " + args[0]);
            }
            // decomp.sh treats a dump without this last line as truncated.
            out.println("// end of dump");
        } finally {
            decompiler.dispose();
        }
    }
}
