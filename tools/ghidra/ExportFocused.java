// Export function evidence for the Awair 1.4.1 investigation.
// @category Awair
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import java.io.*;
import java.util.*;

public class ExportFocused extends GhidraScript {
    private TreeMap<Long,Function> selected = new TreeMap<>();
    private PrintWriter refs;
    private void references(Address target, int depth) {
        for (Reference ref : currentProgram.getReferenceManager().getReferencesTo(target)) {
            Address from = ref.getFromAddress();
            Function f = getFunctionContaining(from);
            refs.println(target + "\t" + from + "\t" + (f == null ? "data" : f.getEntryPoint()) + "\t" + ref.getReferenceType());
            if (f != null) selected.put(f.getEntryPoint().getOffset(), f);
            else if (depth > 0) references(from, depth-1);
        }
    }
    public void run() throws Exception {
        File out = new File(getScriptArgs()[0]); out.mkdirs();
        refs = new PrintWriter(new File(out,"references.tsv"));
        long[] targets = {0x08066df5L,0x0806b042L,0x0806b070L,0x0806b2f5L,
            0x0806b528L,0x0806b29cL,0x0806b45cL,0x0806b470L,0x0806bc02L,
            0x0806bc12L,0x0806cf2bL,0x0806aa1eL,0x0806ab35L,0x0806acafL,
            0x0806ad8aL,0x08072436L,0x0806b937L,0x0806b97bL,0x0806bd49L,
            0x0806bd12L,0x0806bc72L,0x080678f0L};
        for (long n : targets) references(toAddr(n),2);
        refs.close();
        try (PrintWriter inventory = new PrintWriter(new File(out,"functions.tsv"))) {
            FunctionIterator fs=currentProgram.getFunctionManager().getFunctions(true);
            while(fs.hasNext()) {Function f=fs.next();inventory.println(f.getEntryPoint()+"\t"+f.getName()+"\t"+f.getBody().getNumAddresses());}
        }
        // Additional addresses may be supplied on subsequent -process runs.
        String[] args=getScriptArgs();
        for(int i=1;i<args.length;i++) {
            Function f=getFunctionContaining(toAddr(Long.decode(args[i])));
            if(f!=null) selected.put(f.getEntryPoint().getOffset(),f);
        }
        DecompInterface decompiler=new DecompInterface();decompiler.openProgram(currentProgram);
        for(Function f:selected.values()) {
            DecompileResults r=decompiler.decompileFunction(f,60,monitor);
            try(PrintWriter c=new PrintWriter(new File(out,f.getEntryPoint()+".c"))) {
                c.println("// "+f.getEntryPoint()+" "+f.getName());
                if(r.decompileCompleted()) c.println(r.getDecompiledFunction().getC());
                else c.println("// Decompilation failed: "+r.getErrorMessage());
            }
        }
        decompiler.dispose();println("Exported "+selected.size()+" focused functions to "+out);
    }
}
