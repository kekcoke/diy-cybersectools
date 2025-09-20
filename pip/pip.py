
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

    
def is_valid_ip_address(ip_address):
    """
    Validate the provided IP address (IPv4 or IPv6).
    Returns True if valid, False otherwise.
    """
    try:
        if '/' in ip_address:
            # Handle CIDR notation for networks
            ipaddress.ip_network(ip_address, strict=False)
        else:
            # Handle single IP addresses
            ipaddress.ip_network(ip_address)
        return True
    except ValueError:
        return False

def get_port_range():
    """
    Prompt the user to enter a port range for scanning.
    Returns a string representing the port range (e.g., "1-65535").
    """

    # Loop until valid input is received
    while True:

        # Prompt user for port range
        port_range = input("Enter port range to scan (e.g., 1-65535) or press Enter for default (1-1024): ").strip()
        
        # Handle default case
        if not port_range:
            return "1-1024"  # Default port range
        
        # Validate port range format
        try:
            start, end = map(int, port_range.split('-'))

            # Ensure ports are within valid range
            if 1 <= start <= 65535 and 1 <= end <= 65535 and start <= end:
                return f"{start}-{end}"
            else:
                print("Invalid port range. Please enter values between 1 and 65535.")
        
        except ValueError:
            print("Invalid format. Please enter the port range in the format 'start-end'.")

def scan_ip_address(ip_address, port_range):
    """
    Perform an nmap scan on the specified IP address.
    Displays open ports, services, and OS detection results.

    Args:
        ip_address (str): The target IP address to scan.
        port_range (str): The range of ports to scan (e.g., "1-65535").
    
    Returns:
        None. Prints results to console.
    Note:
        Results vary based on privilege level.
        1. With elevated privileges: SYN scan, OS detection.
        2. Without elevated privileges: TCP connect scan only.
    """

    print(f"\n{'='*50}")
    print(f"Starting scan on {ip_address} for ports {port_range}...")
    print(f"{'='*50}")

    # Initialize nmap scanner
    nm = nmap.PortScanner()

    try:

        # Determine scan arguments based on privilege level
        if check_privileges():
            # Advanced scan with SYN stealth, service detection, and OS fingerprinting
            # -sS: TCP SYN scan (stealthy, requires root)
            # -sV: Version detection for services
            # -O:  OS detection (requires root)
            # -T4: Aggressive timing template (faster scanning)
            scan_args = f'-sS -sV -O -T4'
            print("Running privileged scan (SYN + OS detection)...")
        else:
            # Basic TCP connect scan for unprivileged users
            # -sT: TCP connect scan (doesn't require root)
            # -sV: Version detection for services
            scan_args = f'-sT -sV -T4'
            print("Running unprivileged scan (TCP connect)...")
            print("Note: For SYN scan and OS detection, run as administrator/root")

        # Execute scan 
        print(f"Scan arguments: nmap {scan_args} {ip_address}")
        nm.scan(ip_address, arguments=scan_args)


    except nmap.PortScannerError as e:
        print(f"nmap error: {e}")
    except Exception as e:
        print(f"An error occurred during scanning: {e}")

    # Check if the IP address was found in the scan results or host is down
    if ip_address not in nm.all_hosts():
        print(f"\nNo information found for {ip_address}. The host may be down, scan blocked.")
        return
    
    # Display host info & scan results
    host_status = nm[ip_address].state()
    print(f" Host Status: {host_status}")
    

    # Check if the host is up
    if nm[ip_address].state() == 'up':
        print(f"\nHost {ip_address} is up.")

        # Display OS detection results if available
        if 'osmatch' in nm[ip_address]:
            print("\nOperating System Detection:")

            # Sort OS matches by accuracy, descending
            os_matches = sorted(nm[ip_address]['osmatch'], 
                                key=lambda x: x['accuracy'], reverse=True)
            
            # Show top 3 OS matches
            for osmatch in enumerate(os_matches[:3], start=1):
                print(f" {osmatch[0]}. {osmatch[1]['name']} (Accuracy: {osmatch[1]['accuracy']}%)")

        else:
            print("\nOS detection not available or not performed.")
        
        # Eval ports and services
        open_ports_found = False

        for pcl in nm[ip_address].all_protocols():
            print(f"\nProtocol: {pcl.upper()}")

            # Get all scanned ports given protocol
            ports = nm[ip_address][pcl].keys()
            # Sort 
            sorted_ports = sorted(ports, key=int)

            # Filter and show only open ports
            for port in sorted_ports:
                port_info = nm[ip_address][pcl][port]
                port_state = port_info['state']
            
                # Only show open ports
                if port_state == 'open':
                    open_ports_found = True
                    service = port_info.get('name', 'UNKNOWN')
                    product = port_info.get('product', 'N/A')
                    version = port_info.get('version', 'N/A')
                    extra_info = port_info.get('extrainfo', '')

                    # Format output
                    print(f"  Port {port}/{pcl} - {port_state} - Service: {service} "
                          f"Product: {product} Version: {version} {extra_info}".strip())

        if not open_ports_found:
            print("\nNo open ports found in the specified range.")
            print("Consider expanding the port range or checking firewall settings.")

    else:
        print(f"\nHost {ip_address} is down or not responding.")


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
    if not nmap.__version__:
        print("Error: nmap is not installed or not found in PATH.")
        sys.exit(1)
    else :
        print(f"nmap version: {nmap.__version__}")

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

            # Get port range from user
            port_range = get_port_range()

            # Execute nmap scan
            scan_ip_address(user_input, port_range)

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