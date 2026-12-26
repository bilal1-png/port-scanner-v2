"""Local AI scanning agent (Ollama). The code, not the model, enforces the limits."""
import json
import urllib.request

from scanner.core import scan_range
from scanner.scope import check_scope

MODEL = "qwen3"
MAX_STEPS = 5
MAX_PORTS = 1024

TOOLS = [{"type": "function", "function": {
    "name": "scan_ports",
    "description": "TCP scan a port range on the authorized target.",
    "parameters": {"type": "object", "required": ["start", "end"], "properties": {
        "start": {"type": "integer"}, "end": {"type": "integer"}}}}}]


def ask(messages):
    body = json.dumps({"model": MODEL, "messages": messages,
                       "tools": TOOLS, "stream": False}).encode()
    req = urllib.request.Request("http://localhost:11434/api/chat", body,
                                 {"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=600) as r:
        return json.load(r)["message"]


def run_tool(target, args):
    try:
        start, end = int(args["start"]), int(args["end"])
    except (KeyError, TypeError, ValueError):
        return "Refused: start and end must be integers."
    if not (1 <= start <= end <= 65535 and end - start < MAX_PORTS):
        return f"Refused: valid ports only, at most {MAX_PORTS} per scan."
    print(f"[agent] scanning {target} ports {start}-{end}")
    return f"Open ports: {scan_range(target, start, end)}"


def main():
    try:
        target = check_scope(input("Target host or IP: ").strip())
    except ValueError as e:
        raise SystemExit(f"{e}. Refused.")
    messages = [
        {"role": "system", "content": "You help with an authorized port check. "
         "Scan common ports first. Then report only what the tool returned, "
         "with the risk and fix for each open port. Do not suggest exploits."},
        {"role": "user", "content": "Check this target."}]

    for _ in range(MAX_STEPS):
        reply = ask(messages)
        messages.append(reply)
        calls = reply.get("tool_calls")
        if not calls:
            print(reply.get("content", ""))
            return
        for call in calls[:1]:
            name = call["function"]["name"]
            result = (run_tool(target, call["function"]["arguments"])
                      if name == "scan_ports" else "Unknown tool.")
            messages.append({"role": "tool", "tool_name": name, "content": result})
        reply["tool_calls"] = calls[:1]
    print("Step limit reached.")


if __name__ == "__main__":
    main()
