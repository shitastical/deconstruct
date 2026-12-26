# Export Ghidra functions, callers, callees, and string references as JSONL.
# Jython 2.7 compatible.
# Usage:
#   analyzeHeadless <proj_dir> <proj_name> -import <bin> -scriptPath scripts \
#       -postScript ghidra_export.py <out.jsonl>
@category ReNext
import json
import sys
from ghidra.program.model.symbol import RefType


def get_output_path():
    args = getScriptArgs()
    if len(args) > 0:
        return args[0]
    return "ghidra_export.jsonl"


def collect_string_refs(program, func, listing, ref_mgr):
    found = []
    seen = set()
    body = func.getBody()
    addr_iter = body.getAddresses(True)
    while addr_iter.hasNext():
        addr = addr_iter.next()
        refs = ref_mgr.getReferencesFrom(addr)
        for ref in refs:
            if not ref.isMemoryReference():
                continue
            to_addr = ref.getToAddress()
            data = listing.getDefinedDataAt(to_addr)
            if data is None:
                continue
            dt_name = str(data.getDataType().getName()).lower()
            if "string" in dt_name or "unicode" in dt_name:
                val = data.getValue()
                if val is not None:
                    s = unicode(val) if sys.version_info[0] < 3 else str(val)
                    if len(s) > 256:
                        s = s[:256]
                    if s and s not in seen:
                        seen.add(s)
                        found.append(s)
            if len(found) >= 64:
                return found
    return found


def main():
    out_path = get_output_path()
    fm = currentProgram.getFunctionManager()
    listing = currentProgram.getListing()
    ref_mgr = currentProgram.getReferenceManager()
    out = open(out_path, "w")
    count = 0
    try:
        funcs = fm.getFunctions(True)
        while funcs.hasNext():
            func = funcs.next()
            name = func.getName()
            addr = func.getEntryPoint().toString()
            size = int(func.getBody().getNumAddresses())
            callers = []
            callees = []
            try:
                c_iter = func.getCallingFunctions(monitor)
                while c_iter.hasNext():
                    callers.append(c_iter.next().getName())
            except Exception:
                pass
            try:
                c_iter = func.getCalledFunctions(monitor)
                while c_iter.hasNext():
                    callees.append(c_iter.next().getName())
            except Exception:
                pass
            strings = collect_string_refs(currentProgram, func, listing, ref_mgr)
            record = {
                "name": name,
                "addr": "0x" + addr if not addr.startswith("0x") else addr,
                "size": size,
                "callers": sorted(list(set(callers))),
                "callees": sorted(list(set(callees))),
                "strings": strings,
            }
            out.write(json.dumps(record) + "\n")
            count += 1
    finally:
        out.close()
    print("[ghidra_export] wrote %d functions to %s" % (count, out_path))


main()
