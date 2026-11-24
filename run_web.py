"""
CVEHunterAI — Web Platform Launcher
Starts the live FastAPI security platform with optional worldwide public sharing.
"""
import sys
import os
import argparse
import socket
import subprocess
import threading
import time

from rich.console import Console
from rich.panel import Panel

console = Console()


def get_local_ip() -> str:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"


def start_public_tunnel(port: int):
    """Attempts to spawn a public tunnel via cloudflared or npx localtunnel."""
    console.print("\n[bold cyan]🌐 Initializing public tunnel for worldwide access...[/bold cyan]")
    
    # Try npx localtunnel
    try:
        proc = subprocess.Popen(
            ["npx.cmd", "localtunnel", "--port", str(port)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        for line in proc.stdout:
            if "your url is:" in line.lower():
                url = line.split("is:")[-1].strip()
                console.print()
                console.print(Panel.fit(
                    f"[bold green]🌍 LIVE WORLDWIDE PUBLIC URL:[/bold green]\n"
                    f"[bold white]{url}[/bold white]\n"
                    f"[dim]Anyone in the world can now access your CVEHunterAI web scanner![/dim]",
                    border_style="green",
                    padding=(1, 3)
                ))
                console.print()
                break
    except Exception as e:
        console.print(f"[yellow]Could not launch public tunnel: {e}[/yellow]")
        console.print("[dim]Tip: You can deploy with Docker or cloud providers (Render, Railway, Fly.io).[/dim]")


def main():
    parser = argparse.ArgumentParser(description="Launch CVEHunterAI Live Web Platform")
    parser.add_argument("--host", default="0.0.0.0", help="Host interface (default: 0.0.0.0)")
    parser.add_argument("--port", type=int, default=8000, help="Server port (default: 8000)")
    parser.add_argument("--share", action="store_true", help="Generate an instant public HTTPS URL for worldwide access")
    parser.add_argument("--reload", action="store_true", help="Enable automatic code reloading")
    args = parser.parse_args()

    local_ip = get_local_ip()

    console.print()
    console.print(Panel.fit(
        "[bold red]🕵️   CVEHunterAI  v2.5 — LIVE WEB PLATFORM[/bold red]\n"
        "[dim]Advanced Hybrid SAST & AI Vulnerability Hunter[/dim]\n\n"
        f"  🏠 Local:   [bold cyan]http://localhost:{args.port}[/bold cyan]\n"
        f"  📡 Network: [bold cyan]http://{local_ip}:{args.port}[/bold cyan]\n"
        f"  📚 API Docs:[bold cyan]http://localhost:{args.port}/docs[/bold cyan]",
        border_style="red",
        padding=(1, 3)
    ))
    console.print()

    if args.share:
        t = threading.Thread(target=start_public_tunnel, args=(args.port,), daemon=True)
        t.start()

    import uvicorn
    uvicorn.run("app:app", host=args.host, port=args.port, reload=args.reload)


if __name__ == "__main__":
    main()
