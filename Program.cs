// Local audit: which program is listening on each TCP port of THIS Windows PC.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text.Json;

var psi = new ProcessStartInfo("netstat.exe", "-ano")
{
    RedirectStandardOutput = true,
    UseShellExecute = false
};
using var netstat = Process.Start(psi)!;
string output = netstat.StandardOutput.ReadToEnd();
netstat.WaitForExit();

var results = new List<Listener>();
foreach (var line in output.Split('\n'))
{
    var f = line.Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
    // A listening socket has no remote end. This works in any Windows language.
    if (f.Length < 5 || f[0] != "TCP" || (f[2] != "0.0.0.0:0" && f[2] != "[::]:0"))
        continue;

    int colon = f[1].LastIndexOf(':');
    string address = f[1][..colon];
    int port = int.Parse(f[1][(colon + 1)..]);
    int pid = int.Parse(f[^1]);

    string name;
    try { name = Process.GetProcessById(pid).ProcessName; }
    catch (Exception) { name = "unknown"; }

    bool localOnly = address.StartsWith("127.") || address == "[::1]";
    results.Add(new Listener(port, address, pid, name, localOnly ? "this PC only" : "network"));
}

var sorted = results.OrderBy(r => r.Port).ToList();
foreach (var r in sorted)
    Console.WriteLine($"{r.Port,6}  {r.Exposure,-12}  {r.Process} (PID {r.Pid})  {r.Address}");

File.WriteAllText("listeners.json",
    JsonSerializer.Serialize(sorted, new JsonSerializerOptions { WriteIndented = true }));

record Listener(int Port, string Address, int Pid, string Process, string Exposure);
