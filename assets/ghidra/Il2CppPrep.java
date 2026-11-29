// Il2CppPrep - pre-script, runs before auto-analysis.
//  1. Turns off analyzers that are extremely slow on huge IL2CPP binaries.
//  2. On AArch64, finds no-return helpers (IL2CPP exception throwers) cheaply: if the instruction
//     right before a method start is a `bl`, its target never returns. Marking those keeps
//     function bodies from bleeding into each other, which is what the slow
//     "Non-Returning Functions - Discovered" analyzer would otherwise do in ~30 minutes.
// Usage: Il2CppPrep.java [script.json]
//@category Il2Cpp

import java.io.File;
import java.io.FileInputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import com.google.gson.stream.JsonReader;

import ghidra.app.script.GhidraScript;
import ghidra.program.disassemble.Disassembler;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;

public class Il2CppPrep extends GhidraScript {

	private static final String[] OFF = {
		"Decompiler Switch Analysis",
		"Stack",
		"GCC Exception Handlers",
		"Scalar Operand References",
		"Basic Constant Reference Analyzer",
		"Create Address Tables",
		"Embedded Media",
		"Variadic Function Signature Override",
		"Demangler GNU",
	};
	private static final String NORETURN_DISCOVERED = "Non-Returning Functions - Discovered";

	@Override
	protected void run() throws Exception {
		Map<String, String> opts = getCurrentAnalysisOptionsAndValues(currentProgram);
		int applied = 0;
		for (String name : OFF) {
			if (opts.containsKey(name)) {
				try {
					setAnalysisOption(currentProgram, name, "false");
					applied++;
				} catch (Exception e) {
					println("Il2CppPrep: could not disable '" + name + "': " + e.getMessage());
				}
			}
		}
		println("Il2CppPrep: disabled " + applied + " slow analyzers");

		boolean aarch64 = currentProgram.getLanguage().getProcessor().toString().equalsIgnoreCase("AARCH64");
		String[] args = getScriptArgs();
		if (!aarch64 || args.length < 1 || !new File(args[0]).isFile()) {
			println("Il2CppPrep: keeping '" + NORETURN_DISCOVERED + "' on (" + (aarch64 ? "no script.json" : "not AArch64") + ")");
			return;
		}

		List<Long> addrs = readAddresses(new File(args[0]));
		println("Il2CppPrep: scanning " + addrs.size() + " method starts for no-return callees");
		Address base = currentProgram.getImageBase();
		Disassembler dis = Disassembler.getDisassembler(currentProgram, monitor, null);
		Set<Address> targets = new HashSet<>();
		monitor.initialize(addrs.size());
		for (long a : addrs) {
			monitor.checkCancelled();
			monitor.incrementProgress(1);
			if (a < 4) continue;
			Address c = base.add(a - 4);
			if (!currentProgram.getMemory().contains(c)) continue;
			Instruction ins = getInstructionAt(c);
			if (ins == null) {
				dis.disassemble(c, new AddressSet(c, c.add(3)), false);
				ins = getInstructionAt(c);
			}
			if (ins == null || !ins.getMnemonicString().equalsIgnoreCase("bl")) continue;
			Address[] flows = ins.getFlows();
			if (flows.length == 1) targets.add(flows[0]);
		}

		int marked = 0;
		for (Address t : targets) {
			monitor.checkCancelled();
			Function f = getFunctionAt(t);
			if (f == null) {
				try { f = createFunction(t, null); } catch (Exception e) { /* ignore */ }
			}
			if (f != null) {
				f.setNoReturn(true);
				marked++;
			}
		}
		println("Il2CppPrep: marked " + marked + " no-return functions (" + targets.size() + " candidates)");
		if (opts.containsKey(NORETURN_DISCOVERED)) {
			try { setAnalysisOption(currentProgram, NORETURN_DISCOVERED, "false"); } catch (Exception e) { /* ignore */ }
		}
	}

	private List<Long> readAddresses(File json) throws Exception {
		List<Long> out = new ArrayList<>();
		try (JsonReader r = new JsonReader(new InputStreamReader(new FileInputStream(json), StandardCharsets.UTF_8))) {
			r.beginObject();
			while (r.hasNext()) {
				if (r.nextName().equals("Addresses")) {
					r.beginArray();
					while (r.hasNext()) out.add(r.nextLong());
					r.endArray();
				} else {
					r.skipValue();
				}
			}
			r.endObject();
		}
		return out;
	}
}
