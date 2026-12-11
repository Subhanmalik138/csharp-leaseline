// Entry point is the CLI (LeaseLine.Cli), which hosts both the UDP DHCP
// server and this project's HTTP admin API in one process. This file exists
// so the Web SDK project also builds standalone during development.
var builder = WebApplication.CreateBuilder(args);
var app = builder.Build();
app.MapGet("/health", () => Results.Ok(new { status = "ok", service = "leaseline" }));
app.Run();
