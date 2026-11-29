// Il2CppTyped - name and type an IL2CPP binary from Il2CppDumper output, then decompile one
// assembly's methods in parallel into per-class .c files.
//
// Usage (headless post-script):
//   Il2CppTyped.java <script.json> <layouts.json> <game_rvas.txt> <outDir> [retype]
// layouts.json and game_rvas.txt come from build_layouts.py. Naming/typing is done once per
// program (remembered in the program options); later runs only decompile, or with "retype"
// reload the struct layouts first.
//@category Il2Cpp

import java.io.File;
import java.io.FileInputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import com.google.gson.stream.JsonReader;
import com.google.gson.stream.JsonToken;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.decompiler.parallel.DecompileConfigurer;
import ghidra.app.decompiler.parallel.DecompilerCallback;
import ghidra.app.decompiler.parallel.ParallelDecompiler;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.BooleanDataType;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.data.CategoryPath;
import ghidra.program.model.data.CharDataType;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeConflictHandler;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.data.DoubleDataType;
import ghidra.program.model.data.FloatDataType;
import ghidra.program.model.data.IntegerDataType;
import ghidra.program.model.data.LongLongDataType;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.data.ShortDataType;
import ghidra.program.model.data.SignedByteDataType;
import ghidra.program.model.data.Structure;
import ghidra.program.model.data.StructureDataType;
import ghidra.program.model.data.UnsignedIntegerDataType;
import ghidra.program.model.data.UnsignedLongLongDataType;
import ghidra.program.model.data.UnsignedShortDataType;
import ghidra.program.model.data.VoidDataType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Function.FunctionUpdateType;
import ghidra.program.model.listing.ParameterImpl;
import ghidra.program.model.listing.ReturnParameterImpl;
import ghidra.program.model.listing.Variable;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.task.TaskMonitor;

public class Il2CppCode extends GhidraScript {

	static class M {
		long addr;
		String name = "";
		String sig = "";
	}

	static class Out {
		long addr;
		String c;
	}

	private final CategoryPath cat = new CategoryPath("/il2cpp");
	private final Map<String, DataType> prim = new HashMap<>();
	private final Map<String, Structure> structs = new HashMap<>();
	private DataTypeManager dtm;
	private Address base;

	@Override
	protected void run() throws Exception {
		String[] args = getScriptArgs();
		if (args.length < 4) {
			printerr("usage: Il2CppCode <script.json> <layouts.json> <game_rvas.txt> <outDir>");
			return;
		}
		File json = new File(args[0]);
		File layouts = new File(args[1]);
		Path out = Paths.get(args[3]);
		Files.createDirectories(out);
		dtm = currentProgram.getDataTypeManager();
		base = currentProgram.getImageBase();

		Set<Long> game = new HashSet<>();
		for (String line : Files.readAllLines(Paths.get(args[2]), StandardCharsets.UTF_8)) {
			if (!line.isBlank()) game.add(Long.parseLong(line.trim()));
		}
		println("Il2CppCode: " + game.size() + " game method addresses");

		boolean applied = currentProgram.getOptions("Il2CppTyped").getBoolean("applied", false);
		initPrims();
		boolean retype = args.length > 4 && args[4].equals("retype");
		if (!applied || retype) {
			long t0 = System.currentTimeMillis();
			loadLayouts(layouts);
			println("Il2CppCode: types done in " + (System.currentTimeMillis() - t0) / 1000 + "s");
		}

		// Read script.json. Methods are always read (for grouping); the rest only when applying.
		List<M> gameMethods = new ArrayList<>();
		Map<Long, String> stringValues = new LinkedHashMap<>();
		int nMethods = 0, sigOk = 0, sigBad = 0, strings = 0, metas = 0, created = 0;
		Set<Long> signed = new HashSet<>();
		long t1 = System.currentTimeMillis();
		try (JsonReader r = new JsonReader(new InputStreamReader(new FileInputStream(json), StandardCharsets.UTF_8))) {
			r.beginObject();
			while (r.hasNext()) {
				monitor.checkCancelled();
				String key = r.nextName();
				if (key.equals("ScriptMethod")) {
					r.beginArray();
					while (r.hasNext()) {
						M m = readEntry(r);
						nMethods++;
						if (game.contains(m.addr)) gameMethods.add(m);
						if (applied) continue;
						Address a = base.add(m.addr);
						Function f = getFunctionAt(a);
						if (f == null) {
							try { f = createFunction(a, null); if (f != null) created++; } catch (Exception e) { /* ignore */ }
						}
						if (f == null) continue;
						// Shared generic code has many names for one address; a game method's
						// name and signature win, otherwise the first one seen.
						boolean first = signed.add(m.addr);
						if (first) {
							try { f.setName(m.name.replace(' ', '_'), SourceType.USER_DEFINED); } catch (Exception e) { /* keep old */ }
							if (applySignature(f, m.sig)) sigOk++; else sigBad++;
						}
						if (nMethods % 20000 == 0) println("Il2CppCode: methods " + nMethods + " (signatures " + sigOk + ")");
					}
					r.endArray();
				} else if (key.equals("ScriptString")) {
					r.beginArray();
					DataType strPtr = dtm.getPointer(structOrOpaque("System_String_o"));
					while (r.hasNext()) {
						long addr = 0; String value = "";
						r.beginObject();
						while (r.hasNext()) {
							String k = r.nextName();
							if (k.equals("Address")) addr = r.nextLong();
							else if (k.equals("Value") && r.peek() == JsonToken.STRING) value = r.nextString();
							else r.skipValue();
						}
						r.endObject();
						strings++;
						stringValues.put(addr, value);
						if (applied) continue;
						Address a = base.add(addr);
						label(a, "StringLiteral_" + Long.toHexString(addr));
						typeData(a, strPtr);
					}
					r.endArray();
				} else if (!applied && (key.equals("ScriptMetadata") || key.equals("ScriptMetadataMethod"))) {
					boolean isMethod = key.equals("ScriptMetadataMethod");
					DataType miPtr = dtm.getPointer(structOrOpaque("MethodInfo"));
					r.beginArray();
					while (r.hasNext()) {
						M m = readEntry(r);
						metas++;
						Address a = base.add(m.addr);
						label(a, m.name.replace(' ', '_'));
						DataType dt = null;
						if (isMethod) {
							dt = miPtr;
						} else if (m.sig.endsWith("*")) {
							String b = m.sig.replace("*", "").replace("const ", "").replace("struct ", "").trim();
							if (!b.isEmpty() && !prim.containsKey(b)) dt = dtm.getPointer(structOrOpaque(b));
						}
						if (dt != null) typeData(a, dt);
					}
					r.endArray();
				} else if (!applied && key.equals("Addresses")) {
					r.beginArray();
					while (r.hasNext()) {
						Address a = base.add(r.nextLong());
						if (getFunctionAt(a) == null) {
							try { if (createFunction(a, null) != null) created++; } catch (Exception e) { /* ignore */ }
						}
					}
					r.endArray();
				} else {
					r.skipValue();
				}
			}
			r.endObject();
		}
		println("Il2CppCode: " + nMethods + " methods, signatures applied " + sigOk + " / skipped " + sigBad + ", "
			+ strings + " strings, " + metas + " metadata, " + created + " functions created, "
			+ (System.currentTimeMillis() - t1) / 1000 + "s");
		if (!applied) currentProgram.getOptions("Il2CppTyped").setBoolean("applied", true);

		// String literal table for the post-processor.
		StringBuilder sl = new StringBuilder();
		for (Map.Entry<Long, String> e : stringValues.entrySet()) {
			sl.append("StringLiteral_").append(Long.toHexString(e.getKey())).append('\t')
				.append(e.getValue().replace("\\", "\\\\").replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t"))
				.append('\n');
		}
		Files.writeString(out.resolve("_strings.tsv"), sl.toString(), StandardCharsets.UTF_8);

		// Decompile the game methods in parallel.
		Map<Long, Function> byAddr = new LinkedHashMap<>();
		for (M m : gameMethods) {
			Function f = getFunctionAt(base.add(m.addr));
			if (f != null) byAddr.putIfAbsent(m.addr, f);
		}
		println("Il2CppCode: decompiling " + byAddr.size() + " functions for " + gameMethods.size() + " methods");
		final long imageBase = base.getOffset();
		final int total = byAddr.size();
		final java.util.concurrent.atomic.AtomicInteger counter = new java.util.concurrent.atomic.AtomicInteger();
		DecompilerCallback<Out> cb = new DecompilerCallback<Out>(currentProgram, new DecompileConfigurer() {
			@Override
			public void configure(DecompInterface d) {
				DecompileOptions o = new DecompileOptions();
				o.grabFromProgram(currentProgram);
				o.setMaxPayloadMBytes(200);
				d.setOptions(o);
				d.toggleCCode(true);
				d.setSimplificationStyle("decompile");
			}
		}) {
			@Override
			public Out process(DecompileResults res, TaskMonitor m) throws Exception {
				int n = counter.incrementAndGet();
				if (n % 250 == 0) println("Il2CppCode: decompiled " + n + " of " + total);
				Out o = new Out();
				o.addr = res.getFunction().getEntryPoint().getOffset() - imageBase;
				if (res.decompileCompleted() && res.getDecompiledFunction() != null) {
					o.c = res.getDecompiledFunction().getC();
				} else {
					o.c = "// decompile failed: " + res.getErrorMessage() + "\n";
				}
				return o;
			}
		};
		cb.setTimeout(180);
		long t2 = System.currentTimeMillis();
		Map<Long, String> code = new HashMap<>();
		try {
			List<Out> results = ParallelDecompiler.decompileFunctions(cb, new ArrayList<>(byAddr.values()), monitor);
			for (Out o : results) if (o != null) code.put(o.addr, o.c);
		} finally {
			cb.dispose();
		}
		println("Il2CppCode: decompiled " + code.size() + " in " + (System.currentTimeMillis() - t2) / 1000 + "s");

		// One file, one block per address: "//@@ <rva hex> <name>" then the pseudo-C.
		int failed = 0;
		Set<Long> written = new HashSet<>();
		try (java.io.BufferedWriter w = Files.newBufferedWriter(out.resolve("_code.txt"), StandardCharsets.UTF_8)) {
			for (M m : gameMethods) {
				if (!written.add(m.addr)) continue;
				String c = code.get(m.addr);
				if (c == null) { c = "// (no decompile)\n"; failed++; }
				else if (c.startsWith("// decompile failed")) failed++;
				w.write("//@@ " + Long.toHexString(m.addr) + " " + m.name + "\n");
				w.write(c);
				w.write("\n");
			}
		}
		Files.writeString(out.resolve("_base.txt"), Long.toHexString(imageBase), StandardCharsets.UTF_8);
		println("Il2CppCode: done. " + written.size() + " methods (" + failed + " failed) -> " + out);
	}

	// ---- types -------------------------------------------------------------------------------

	private void initPrims() {
		DataType vp = new PointerDataType(VoidDataType.dataType);
		prim.put("void", VoidDataType.dataType);
		prim.put("bool", BooleanDataType.dataType);
		prim.put("char", CharDataType.dataType);
		prim.put("int8_t", SignedByteDataType.dataType);
		prim.put("uint8_t", ByteDataType.dataType);
		prim.put("int16_t", ShortDataType.dataType);
		prim.put("uint16_t", UnsignedShortDataType.dataType);
		prim.put("int32_t", IntegerDataType.dataType);
		prim.put("int", IntegerDataType.dataType);
		prim.put("uint32_t", UnsignedIntegerDataType.dataType);
		prim.put("int64_t", LongLongDataType.dataType);
		prim.put("uint64_t", UnsignedLongLongDataType.dataType);
		prim.put("float", FloatDataType.dataType);
		prim.put("double", DoubleDataType.dataType);
		prim.put("intptr_t", LongLongDataType.dataType);
		prim.put("uintptr_t", UnsignedLongLongDataType.dataType);
		prim.put("size_t", UnsignedLongLongDataType.dataType);
		prim.put("il2cpp_array_size_t", UnsignedLongLongDataType.dataType);
		prim.put("il2cpp_array_lower_bound_t", IntegerDataType.dataType);
		for (String p : new String[] { "Il2CppMethodPointer", "InvokerMethod", "Il2CppMetadataTypeHandle",
			"Il2CppMetadataGenericContainerHandle", "Il2CppMetadataMethodDefinitionHandle", "Il2CppRGCTXData" }) {
			prim.put(p, vp);
		}
	}

	private Structure structOrOpaque(String name) {
		Structure s = structs.get(name);
		if (s == null) {
			DataType existing = dtm.getDataType(cat, name);
			if (existing instanceof Structure) {
				s = (Structure) existing;
			} else {
				s = (Structure) dtm.addDataType(new StructureDataType(cat, name, 0), DataTypeConflictHandler.REPLACE_HANDLER);
			}
			structs.put(name, s);
		}
		return s;
	}

	/** base type name + pointer depth -> data type; null when a by-value type is unknown. */
	private DataType resolve(String baseName, int ptr, boolean allowOpaqueValue) {
		DataType dt = prim.get(baseName);
		if (dt == null) {
			Structure s = structs.get(baseName);
			if (s == null) {
				if (ptr == 0 && !allowOpaqueValue) return null;
				s = structOrOpaque(baseName);
			}
			dt = s;
		}
		for (int i = 0; i < ptr; i++) dt = dtm.getPointer(dt);
		return dt;
	}

	private void loadLayouts(File f) throws Exception {
		// Pass 1: empty shells at their final size, so members can refer to each other.
		// Pass 2: fill members.
		for (int pass = 1; pass <= 2; pass++) {
			int n = 0, bad = 0;
			try (JsonReader r = new JsonReader(new InputStreamReader(new FileInputStream(f), StandardCharsets.UTF_8))) {
				r.beginObject();
				r.nextName();
				r.beginArray();
				while (r.hasNext()) {
					monitor.checkCancelled();
					String name = null; int size = 0;
					List<Object[]> mem = new ArrayList<>();
					r.beginObject();
					while (r.hasNext()) {
						String k = r.nextName();
						if (k.equals("n")) name = r.nextString();
						else if (k.equals("s")) size = r.nextInt();
						else if (k.equals("m")) {
							r.beginArray();
							while (r.hasNext()) {
								r.beginArray();
								Object[] m = new Object[6];
								m[0] = r.nextInt(); m[1] = r.nextString(); m[2] = r.nextInt();
								m[3] = r.nextInt(); m[4] = r.nextString(); m[5] = r.nextLong();
								r.endArray();
								mem.add(m);
							}
							r.endArray();
						} else r.skipValue();
					}
					r.endObject();
					n++;
					if (pass == 1) {
						Structure s = (Structure) dtm.addDataType(new StructureDataType(cat, name, size), DataTypeConflictHandler.REPLACE_HANDLER);
						structs.put(name, s);
					} else {
						Structure s = structs.get(name);
						for (Object[] m : mem) {
							try {
								int off = (Integer) m[0];
								int arr = (Integer) m[3];
								DataType dt = resolve((String) m[1], (Integer) m[2], false);
								if (dt == null) { bad++; continue; }
								int len = dt.getLength();
								if (arr > 0) {
									// keep huge "flexible" arrays inside the struct's declared size
									long room = (long) size - off;
									int count = (int) Math.min(arr, Math.max(1, room / Math.max(len, 1)));
									dt = new ArrayDataType(dt, count, len);
									len = dt.getLength();
								}
								if (len <= 0 || (long) off + len > s.getLength()) { bad++; continue; }
								s.replaceAtOffset(off, dt, len, (String) m[4], null);
							} catch (Exception e) {
								bad++;
							}
						}
					}
					if (n % 2000 == 0) println("Il2CppCode: types pass " + pass + ": " + n);
				}
				r.endArray();
				r.endObject();
			}
			println("Il2CppCode: types pass " + pass + " done: " + n + " structs, " + bad + " members skipped");
		}
	}

	// ---- signatures --------------------------------------------------------------------------

	private boolean applySignature(Function f, String sig) {
		try {
			int close = sig.lastIndexOf(')');
			int open = sig.indexOf('(');
			if (open < 0 || close < open) return false;
			String head = sig.substring(0, open).trim();
			int sp = head.lastIndexOf(' ');
			if (sp < 0) return false;
			DataType ret = parseType(head.substring(0, sp), false);
			if (ret == null) return false;
			List<Variable> params = new ArrayList<>();
			Set<String> names = new HashSet<>();
			String inner = sig.substring(open + 1, close).trim();
			if (!inner.isEmpty() && !inner.equals("void")) {
				for (String p : inner.split(",")) {
					p = p.trim();
					int i = p.length();
					while (i > 0 && (Character.isLetterOrDigit(p.charAt(i - 1)) || p.charAt(i - 1) == '_')) i--;
					String name = p.substring(i);
					String type = p.substring(0, i).trim();
					if (name.isEmpty() || type.isEmpty()) return false;
					// value-type instance methods really take a pointer to the struct
					DataType dt = parseType(type, name.equals("__this"));
					if (dt == null) return false;
					while (!names.add(name)) name = name + "_";
					params.add(new ParameterImpl(name, dt, currentProgram));
				}
			}
			f.updateFunction(null, new ReturnParameterImpl(ret, currentProgram), params,
				FunctionUpdateType.DYNAMIC_STORAGE_FORMAL_PARAMS, true, SourceType.USER_DEFINED);
			return true;
		} catch (Exception e) {
			return false;
		}
	}

	private DataType parseType(String s, boolean forcePointer) {
		int ptr = 0;
		for (int i = 0; i < s.length(); i++) if (s.charAt(i) == '*') ptr++;
		String b = s.replace("*", " ").replace("const ", " ").replace("struct ", " ").trim();
		if (b.isEmpty() || b.indexOf(' ') >= 0) return null;
		if (forcePointer && ptr == 0 && !prim.containsKey(b)) ptr = 1;
		return resolve(b, ptr, false);
	}

	// ---- helpers -----------------------------------------------------------------------------

	private M readEntry(JsonReader r) throws Exception {
		M m = new M();
		r.beginObject();
		while (r.hasNext()) {
			String k = r.nextName();
			if (k.equals("Address")) m.addr = r.nextLong();
			else if (k.equals("Name") && r.peek() == JsonToken.STRING) m.name = r.nextString();
			else if (k.equals("Signature") && r.peek() == JsonToken.STRING) m.sig = r.nextString();
			else r.skipValue();
		}
		r.endObject();
		return m;
	}

	private void label(Address a, String name) {
		if (name == null || name.isEmpty()) return;
		try {
			createLabel(a, name, true, SourceType.USER_DEFINED);
		} catch (Exception e) {
			// invalid symbol name; skip
		}
	}

	private void typeData(Address a, DataType dt) {
		try {
			clearListing(a, a.add(dt.getLength() - 1));
			createData(a, dt);
		} catch (Exception e) {
			// not typeable (overlaps code, outside memory); the label is still there
		}
	}

	private static final Set<String> RESERVED = new HashSet<>(List.of(
		"CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
		"LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"));

	private static String fileNameFor(String cls, Set<String> used) {
		String s = cls.replaceAll("[^A-Za-z0-9_.]", "_").replaceAll("_{2,}", "_");
		while (s.startsWith(".")) s = s.substring(1);
		if (s.isEmpty()) s = "_class";
		boolean mangled = false;
		if (s.length() > 100) { s = s.substring(0, 100); mangled = true; }
		if (RESERVED.contains(s.toUpperCase())) s = "_" + s;
		String hash = Integer.toHexString(cls.hashCode());
		String fn = mangled ? s + "_" + hash + ".c" : s + ".c";
		if (!used.add(fn.toLowerCase())) {
			fn = s + "_" + hash + ".c";
			int n = 2;
			while (!used.add(fn.toLowerCase())) fn = s + "_" + hash + "_" + (n++) + ".c";
		}
		return fn;
	}
}
