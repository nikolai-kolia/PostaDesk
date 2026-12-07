import argparse
import os
import socket
import sys
import threading
import webbrowser

# Do not inherit browser debug logging that may contain field values or URLs.
for option in ("DEBUG","PWDEBUG","DEBUG_FILE"):
    os.environ.pop(option,None)

import uvicorn
from app import create_app

if __name__ == "__main__":
    cli = argparse.ArgumentParser(description="Авиапочта — локальный кабинет")
    cli.add_argument("--port",default=8765,type=int)
    cli.add_argument("--open",action="store_true")
    args = cli.parse_args()
    url = f"http://127.0.0.1:{args.port}/"
    # Own the listening socket before starting an instance or opening the browser.
    sock = socket.socket()
    if hasattr(socket,"SO_EXCLUSIVEADDRUSE"):
        sock.setsockopt(socket.SOL_SOCKET,socket.SO_EXCLUSIVEADDRUSE,1)
    try:
        sock.bind(("127.0.0.1",args.port))
    except OSError:
        sys.exit(f"Порт {args.port} занят. Если Авиапочта уже запущена, откройте {url}")
    sock.listen()
    app = create_app()
    if args.open:
        threading.Timer(1,lambda:webbrowser.open(url)).start()
    print(f"Авиапочта: {url}",flush=True)
    uvicorn.Server(uvicorn.Config(app,access_log=False,log_level="critical")).run(sockets=[sock])

