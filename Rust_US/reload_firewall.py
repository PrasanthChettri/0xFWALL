import os
import signal
import subprocess
import sys

def get_pid(process_name):
    try:
        # -x matches the process name exactly. -f would match any command line
        # that mentions it, such as an editor or `cargo run` in Rust_US/.
        output = subprocess.check_output(["pgrep", "-x", process_name])
        return [int(pid) for pid in output.decode().split()]
    except subprocess.CalledProcessError:
        return []

def main():
    process_name = "Rust_US"
    pids = get_pid(process_name)

    if not pids:
        print(f"[!] Error: No process found matching '{process_name}'")
        sys.exit(1)

    # We send the signal to the first match, or all matches if preferred
    for pid in pids:
        try:
            print(f"[*] Sending SIGHUP to {process_name} (PID: {pid})...")
            os.kill(pid, signal.SIGHUP)
            print("[+] Signal sent successfully.")
        except PermissionError:
            print(f"[!] Error: Insufficient permissions to signal PID {pid}. Try running with sudo.")
        except ProcessLookupError:
            print(f"[!] Error: Process {pid} disappeared before signal could be sent.")
        except Exception as e:
            print(f"[!] An unexpected error occurred: {e}")

if __name__ == "__main__":
    main()
