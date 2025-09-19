
#!/usr/bin/env python3
"""
PIP (Peek-the-IP) - Enhanced IP Address Scanner
A cybersecurity tool for network reconnaissance and port scanning.

Security Note: This tool requires elevated privileges for SYN scanning and OS detection.
Use only on networks you own or have explicit permission to test.
"""

import ipaddress
import nmap
import os 
import platform 
import sys

def show_banner():
    """
    Display the application banner with version and author information.
    """

    banner = """
    ╔══════════════════════════════════════════════════════════════╗
    ║                    🔍 PIP: Peek-the-IP! 🔍                   ║
    ║                  Advanced IP Scanner Tool                    ║
    ╠══════════════════════════════════════════════════════════════╣
    ║  📋 Features:                                                ║
    ║    • IPv4/IPv6 address scanning                              ║
    ║    • Port discovery and service detection                    ║
    ║    • Operating system fingerprinting                         ║
    ║    • Privilege-aware scanning modes                          ║
    ╚══════════════════════════════════════════════════════════════╝
    
    📖 Usage Instructions:
    • Enter a valid IPv4 or IPv6 address to scan
    • Type 'quit' or 'exit' to terminate the application
    • For advanced features, run as administrator/root
    
    ⚠️  Legal Notice: Only scan networks you own or have permission to test!
    """
    print(banner)

def check_privileges():
    """
    Check if the script is running with sufficient privileges for advanced scans.
    Returns True if permitted. False otherwise.
    """
    # Check if running on Windows
    if platform.system() == "Windows":
        try:
            # Attempt to access a Windows admin-only registry key
            import winreg
            winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, 
                          "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run")
            return True
        except (ImportError, PermissionError):
            return False
    else:
        # For Unix-like systems (Linux, macOS), check if effective UID is 0 (root)
        return os.geteuid() == 0


# def scan_ip_address(ip_address):
    
def is_valid_ip_address(ip_address):
    """
    Validate the provided IP address (IPv4 or IPv6).
    Returns True if valid, False otherwise.
    """
    try:
        ipaddress.ip_address(ip_address)
        return True
    except ValueError:
        return False

def main():
    """
    Main application loop handling user input and coordinating scan operations.
    Implements continuous scanning until user chooses to exit.
    """

    # Force clean screen on startup.
    os.system('cls' if platform.system() == 'nt' else 'clear')

    # Show banner
    show_banner()

    # Verify nmap installation
    if not nmap.nmap_version():
        print("Error: nmap is not installed or not found in PATH.")
        sys.exit(1)
    else :
        print(f"nmap version: {nmap.nmap_version()[0]}")

    # Check privilege level
    has_privileges = check_privileges()
    if has_privileges:
        print("Running with elevated privileges. Full scan capabilities enabled.")
    else:
        print("Warning: Not running with elevated privileges. Some scan features may be limited.")

    # Main input loop
    print("\n" + "="*60)

    while True:
        try:
            # Get IP address input from user
            user_input = input("\nEnter an IP address to scan (or 'quit' to exit): ").strip()

            # Check for exit commands and terminate
            if user_input.lower() in ['quit', 'exit', '-1', 'q']:
                print("\nExiting PIP. Goodbye!")
                break

            # Handle empty input
            if not user_input:
                print("\nNo input provided. Please enter a valid IP address.")
                continue
            
            # Validate IP address format
            if not is_valid_ip_address(user_input):
                print("\nInvalid IP address format. Please enter a valid IPv4 or IPv6 address.")
                continue

        except KeyboardInterrupt:
            # Handle Ctrl+C gracefully
            print("\n\nScan interrupted by user. Exiting... ")
            break;

        except Exception as e:
            print(f"\n\n An unexpected error occurred: {e}")

if __name__ == "__main__":
    """
    Entry point for the PIP application.
    Execute main function. Run script; not imported as a module.
    """

    try:
        main()
    except Exception as e:
        print(f"An unexpected error occurred: {e}")
        sys.exit(1)