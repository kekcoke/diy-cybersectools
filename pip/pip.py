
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

def ping_test(nm, ip_address):
    """Perform a simple ping test to check host availability"""

    try:
        # Ping the host
        ping_result = nm.scan(ip_address, arguments='-sn')

        # Check if host is up
        if ip_address in nm.all_hosts():
            print(f"✅ Host {ip_address} responds to ping - trying limited port scan...")

            # Try a quick scan of common ports
            nm.scan(ip_address, '22,80,443', arguments=scan_args.replace('-O', ''))  # Remove OS detection
            
            # Show results if any ports are open
            if 'tcp' in nm[ip_address]:
                show_results(nm, ip_address)
            else:
                print("No open ports found in quick scan")
        else:
            print(f"❌ Host {ip_address} does not respond to ping")

    except Exception as ping_e:
        print(f"❌ Connectivity test failed: {ping_e}")

def progressive_scan(ip_address, port_range):
    """Perform progressive scanning with multiple methods
    
    Returns: (success: bool, results: dict)
    """

    nm = nmap.PortScanner()
    is_root = check_privileges()

    # Different scan arguments, -Pn being the last resort
    scan_methods = [
        ('-sn -PE -PS22,80,443', "Ping + SYN scan on common ports"),
        ('-sn -PS21,25,53,80,135,139,443,445', "Ping + SYN scan on extended common ports"),
        ('-sn -PU53,67,123,161 -PS22,80', "UDP + TCP discovery"),
        ('-sn -PR', "ARP ping scan (local network only)"),
        ('--top-ports 20 --open', "Top 20 ports scan"),
        ('-Pn', "No ping - treat all hosts as online (last resort)")
    ]

    found_hosts = []

    # Step 1. For a single IP address, try direct scan first
    if '/' not in ip_address:
        print(f"\nAttempting direct scan on {ip_address}...")

        if is_root:
            direct_args = ['-sS -sV -O -T4', '-sS -sV -T4']
        else:
            direct_args = ['-sT -sV -T4']
        
        for args in direct_args:
            try:
                result = nm.scan(ip_address, port_range, arguments=args)
                if ip_address in nm.all_hosts():
                    print(f"Direct scan success with: '{args}'")
                    return True, { ip_address: nm[ip_address] }
            except Exception as e:
                print(f"Direct scan failed with args: '{args}'. Error details: {e}")
                continue

    # Step 2. Try other methods progressively
    print(f"\nStarting progressive scanning methods on {ip_address}...")
    
    for args, args_desc in scan_methods:
        print(f" . Trying method: {args_desc} with args: '{args}'")
        try:
            result = nm.scan(ip_address, port_range, arguments=args)
            hosts = [h for h in nm.all_hosts() if not h.endswith('.1')]  # Filter gateway

            if hosts:
                print(f"Hosts found: {hosts}")
                found_hosts = hosts
                break  # Exit loop on first success
        except Exception as e:
            print(f"Method '{args_desc}' failed: {e}")
            continue
    
    # Step 3. Detailed scan per found host
    if found_hosts:
        print(f"\nScanning found hosts: {found_hosts}")
        results = {}
        for host in found_hosts:
            if is_root:
                scan_args = ['-sS -sV -O -T4', '-sS -sV -T4', '-sT -sV -T4']
            else:
                scan_args = ['-sT -sV -T4']

            for args in scan_args:
                try:
                    result = nm.scan(host, port_range, arguments=args)
                    if host in nm.all_hosts():
                        results[host] = nm[host]
                        print(f"Detailed scan success on {host} with args: '{args}'")
                        break  # Exit loop on first success
                except Exception as e:
                    print(f"Detailed scan failed on {host} with args: '{args}'. Error details: {e}")
                    continue
        
        return len(results) > 0, results
    
    # Step 4. LAST RESORT: Use -Pn
    print(f"All methods exhausted. Trying last resort: '-Pn'...")

    if is_root:
        pn_args = ['-sS -sV -O -T4 -Pn', '-sS -sV -T4 -Pn']
    else:
        pn_args = ['-sT -sV -T4 -Pn']
    
    for args in pn_args:
        try:
            print(f" . Trying args: '{args}'")
            result = nm.scan(ip_address, port_range, arguments=args)
            
            found = nm.all_hosts
            if found:
                print(f"Hosts found with -Pn: {found}")
                results = { host: nm[host] for host in found }
                print(f"-Pn scan found: { list(found)}")
                return True, results
            else:
                print(f"-Pn scan found no hosts.")

        except Exception as e:
            print(f"-Pn method failed with args: '{args}'. Error details: {e}")
            continue
    
    print(f"All methods failed to find hosts.")
    return False, {}

def scan_individual_host(nm, ip_address, port_range, scan_args):
    """Scan a single host"""
    
    # Separator
    print(f"\n{'='*60}")
    print(f"Scanning host: {ip_address}")
    print(f"{'='*60}")
    
    try:
        
        # First try: Standard scan
        try:
            nm.scan(ip_address, port_range, arguments=scan_args)
        except Exception as e1:
            print(f"\nMethod 1 failed: {e1}")
            print("Trying Method 2...")

            #   Second try: Scan with port range in arguments
            full_args = f'{scan_args} -p {port_range}'
            nm.scan(ip_address, arguments=full_args)
        
    except Exception as e:
        print(f"❌ Scan failed for {ip_address}: {e}")
        return

    # Process results
    # If host not found in results
    if ip_address not in nm.all_hosts():
        print(f"❌ Host {ip_address} not found in results.")
        print("Possible reasons:")
        print("  • Host is down or unreachable")
        print("  • Firewall blocking scan")
        print("  • Network configuration issue")
        
        # Attempt ping test as fallback
        if ping_test(nm, ip_address):
            print(f"✅ Host {ip_address} is reachable via ping.")
        else:
            print(f"❌ Host {ip_address} is not reachable via ping.")
        return
    
    # Print results on console
    show_results(nm, ip_address)

def show_results(nm, ip_address):
    """Show scan results for a host via console session"""
    
    # Get and show host status
    host_status = nm[ip_address].state()
    print(f"\n📊 Host Status: {host_status}")
    
    if host_status != 'up':
        print(f"❌ Host {ip_address} is {host_status}")
        return
    
    print(f"✅ Host {ip_address} is up and responding")
    
    # Show OS detection results if available
    if 'osmatch' in nm[ip_address] and nm[ip_address]['osmatch']:
        print(f"\n🖥️  Operating System Detection:")
        
        # Sort OS matches by accuracy, descending
        os_matches = sorted(nm[ip_address]['osmatch'], 
                          key=lambda x: int(x['accuracy']), reverse=True)
        
        # Show TOP 3 OS matches
        for i, osmatch in enumerate(os_matches[:3], 1):
            print(f"  {i}. {osmatch['name']} (Accuracy: {osmatch['accuracy']}%)")
    else:
        print(f"\n🖥️  OS detection: Not available")
    
    # Show ports and services
    open_ports_found = False
    total_ports_scanned = 0
    
    # Show results per protocol
    for protocol in nm[ip_address].all_protocols():
        print(f"\n🔍 Protocol: {protocol.upper()}")
        
        # Get and sort ports
        ports = nm[ip_address][protocol].keys()
        sorted_ports = sorted(ports, key=int)
        total_ports_scanned += len(sorted_ports)
        
        # Show open ports
        open_ports_this_protocol = []
        for port in sorted_ports:
            port_info = nm[ip_address][protocol][port]
            port_state = port_info['state']
            
            # Only show open ports and services
            if port_state == 'open':
                open_ports_found = True
                open_ports_this_protocol.append(port)
                
                service = port_info.get('name', 'unknown')
                product = port_info.get('product', '')
                version = port_info.get('version', '')
                extra_info = port_info.get('extrainfo', '')
                
                # Build service description string
                service_desc = service

                if product and product != '':
                    service_desc += f" ({product}"

                    if version and version != '':
                        service_desc += f" {version}"

                    service_desc += ")"

                # Build extra info string
                if extra_info and extra_info != '':
                    service_desc += f" - {extra_info}"
                
                print(f"  ✅ {port}/{protocol}: {service_desc}")
        
        # Show summary for this protocol
        if open_ports_this_protocol:
            print(f"  📋 Open ports: {', '.join(map(str, open_ports_this_protocol))}")

        else:
            print(f"  ❌ No open ports found")
    
    # Print final summary
    if open_ports_found:
        print(f"\n✅ Scan complete: Found open ports on {ip_address}")
    else:
        print(f"\n❌ No open ports found on {ip_address}")
        print(f"   Scanned {total_ports_scanned} ports")
        print("   Consider:")
        print("   • Expanding port range")
        print("   • Checking host firewall settings")
        print("   • Verifying services are actually running")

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

    # Progressive scanning
    success, results = progressive_scan(ip_address, port_range)
    
    # If scan failed, show error and troubleshooting tips and ping target
    if not success:
        print(f"❌ Scan failed for {ip_address}: {results}")
        printf("Troubleshooting suggestions:")
        print("1. Verify target's IP is accessible")
        print("2. Check network/firewall settings")
        print("3. Try scanning a different IP address")
        print("4. Try other port ranges")

        printf("\n Attempting final connectivity test...")
        nm = nmap.PortScanner()

        if ping_test(nm, ip_address):
            print(f"✅ Host {ip_address} is reachable via ping.")
        return
    
    print(f"\nScan completed for {ip_address}.")
    # show_results(nm, results)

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

    # Separator
    print("\n" + "="*60)

    # Main input loop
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
            # Handle Ctrl/CMD + C gracefully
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