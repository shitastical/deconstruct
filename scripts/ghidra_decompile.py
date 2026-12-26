# Decompile a single function by name or hex address using Ghidra DecompInterface.
# Jython 2.7 compatible.
# Usage:
#   analyzeHeadless <proj_dir> <proj_name> -process <prog> -noanalysis \
#       -scriptPath scripts -postScript ghidra_decompile.py <sym_or_addr> <out.json>
@category ReNext
import json
from ghidra.app.decompiler import DecompInterface
from ghidra.util.task import ConsoleTaskMonitor


def find_target(target):
    fm = currentProgram.getFunctionManager()
    clean = target.strip()
    if clean.lower().startswith("0x"):
        try:
            addr = toAddr(clean)
            f = fm.getFunctionAt(addr)
            if f is None:
                f = fm.getFunctionContaining(addr)
            if f is not None:
                return f
        except Exception:
            pass
    funcs = fm.getFunctions(True)
    while funcs.hasNext():
        f = funcs.next()
        if f.getName() == clean:
            return f
    lower = clean.lower()
    funcs = fm.getFunctions(True)
    while funcs.hasNext():
        f = funcs.next()
        if f.getName().lower() == lower:
            return f
    return None


def main():
    args = getScriptArgs()
    if len(args) < 2:
        print("[ghidra_decompile] expected args: <sym_or_addr> <out.json>")
        return
    target = args[0]
    out_path = args[1]
    func = find_target(target)
    if func is None:
        payload = {"found": False, "target": target, "error": "Function not found"}
        with open(out_path, "w") as fp:
            json.dump(payload, fp)
        return
    decomp = DecompInterface()
    decomp.openProgram(currentProgram)
    try:
        res = decomp.decompileFunction(func, 60, ConsoleTaskMonitor())
        if res is not None and res.decompileCompleted():
            df = res.getDecompiledFunction()
            addr = func.getEntryPoint().toString()
            payload = {
                "found": True,
                "name": func.getName(),
                "addr": "0x" + addr if not addr.startswith("0x") else addr,
                "size": int(func.getBody().getNumAddresses()),
                "signature": df.getSignature() if df is not None else "",
                "code": df.getC() if df is not None else "",
            }
        else:
            err = res.getErrorMessage() if res is not None else "null decompile result"
            payload = {"found": False, "target": target, "error": str(err)}
    finally:
        decomp.dispose()
    with open(out_path, "w") as fp:
        json.dump(payload, fp)
    print("[ghidra_decompile] wrote result for %s to %s" % (target, out_path))


main()
