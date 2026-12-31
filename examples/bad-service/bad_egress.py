# Intentionally defective Python fixture exercising static controls C43, C44, C46.
# DO NOT copy any pattern from this file into production code.
import socket
import subprocess
import traceback


def bad_report(err):
    traceback.print_exc()  # C43
    return str(err)


def bad_ping(host):
    proc = subprocess.run(f"ping -c 1 {host}", shell=True)  # C44
    return proc.returncode


def bad_smtp(host):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.connect((host, 25))  # C46
    return sock
