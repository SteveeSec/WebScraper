# -*- coding: utf-8 -*-
import requests
import socket
import ipaddress
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from rich.markup import escape
import sys
from urllib.parse import urlparse # Explicitly import urlparse for clarity

# Initialize Rich console instance
console = Console()

def analyze_target_full_info(url):
    """
    Analyzes target information comprehensively, including HTTP headers, IP, ASN, ISP, and PORT.
    """
    console.print("[bold cyan][i] Initiating full target reconnaissance...[/bold cyan]")
    
    target_details = {
        "status_code": "N/A",
        "server": "N/A",
        "x_powered_by": "N/A",
        "content_type": "N/A",
        "content_length": "N/A",
        "connection": "N/A",
        "behind_cloudflare": "N/A",
        "ip_address": "N/A",
        "port": "N/A", # Added for the website's port
        "asn": "N/A",
        "isp": "N/A",
        "system": "N/A", # This is a broad category, will try to infer from headers or services
        "web_src_check": "N/A"
    }

    try:
        # Step 1: Get HTTP Headers and Status
        response = requests.get(url, timeout=15, allow_redirects=True)
        target_details["status_code"] = response.status_code
        target_details["server"] = response.headers.get('Server', 'Unknown')
        target_details["x_powered_by"] = response.headers.get('X-Powered-By', 'Unknown')
        target_details["content_type"] = response.headers.get('Content-Type', 'Unknown')
        target_details["content_length"] = int(response.headers.get('Content-Length', 0) or 0)
        target_details["connection"] = response.headers.get('Connection', 'Unknown')
        
        # Check for Cloudflare presence
        server_lower = target_details["server"].lower()
        powered_by_lower = target_details["x_powered_by"].lower()
        if 'cloudflare' in server_lower or 'cloudflare' in powered_by_lower or 'cf-ray' in response.headers:
            target_details["behind_cloudflare"] = "Yes"
        else:
            target_details["behind_cloudflare"] = "No"

        target_details["web_src_check"] = response.text[:1000] + "..." if len(response.text) > 1000 else response.text
        
        console.print(f"[bold light_cyan]  [~] HTTP Status Code: {target_details['status_code']}[/bold light_cyan]")
        console.print(f"[bold light_cyan]  [~] Server: {target_details['server']}[/bold light_cyan]")
        console.print(f"[bold light_cyan]  [~] X-Powered-By: {target_details['x_powered_by']}[/bold light_cyan]")
        console.print(f"[bold light_cyan]  [~] Content-Type: {target_details['content_type']}[/bold light_cyan]")
        console.print(f"[bold light_cyan]  [~] Content-Length: {target_details['content_length']}[/bold light_cyan]")
        console.print(f"[bold light_cyan]  [~] Connection: {target_details['connection']}[/bold light_cyan]")
        console.print(f"[bold light_cyan]  [~] Behind Cloudflare: {target_details['behind_cloudflare']}[/bold light_cyan]\n")

    except requests.exceptions.RequestException as e:
        escaped_e = escape(str(e))
        console.print(f"[bold red][!] HTTP request failed: {escaped_e}. Target might be down or blocking requests, you incompetent fool![/bold red]\n")
    except Exception as e:
        escaped_e = escape(str(e))
        console.print(f"[bold red][!] Unexpected error during HTTP analysis: {escaped_e}[/bold red]\n")

    try:
        # Step 2: Get IP Address and Port
        parsed_url = urlparse(url)
        hostname = parsed_url.hostname
        
        if hostname:
            target_details["ip_address"] = socket.gethostbyname(hostname)
            
            # Determine the port
            if parsed_url.port:
                target_details["port"] = parsed_url.port
            elif parsed_url.scheme == 'https':
                target_details["port"] = 443
            else:
                target_details["port"] = 80
            
            console.print(f"[bold light_cyan]  [~] IP Address: {target_details['ip_address']}[/bold light_cyan]")
            console.print(f"[bold light_cyan]  [~] Port: {target_details['port']}[/bold light_cyan]") # Display the port
        else:
            console.print("[bold red][!] Could not parse hostname from URL, you useless sack of meat![/bold red]")

    except socket.gaierror as e:
        escaped_e = escape(str(e))
        console.print(f"[bold red][!] DNS resolution failed for {hostname}: {escaped_e}. Is the domain valid, you moron?[/bold red]\n")
    except Exception as e:
        escaped_e = escape(str(e))
        console.print(f"[bold red][!] Unexpected error during IP/Port resolution: {escaped_e}[/bold red]\n")

    try:
        # Step 3: Get ASN and ISP using a public API (Hackertarget as an example)
        if target_details["ip_address"] != "N/A":
            asn_isp_response = requests.get(f"https://api.hackertarget.com/aslookup/?q={target_details['ip_address']}", timeout=15)
            if asn_isp_response.status_code == 200 and "error" not in asn_isp_response.text.lower():
                lines = asn_isp_response.text.strip().split('\n')
                if lines:
                    # Example output: "AS12345 EXAMPLE-ISP - AS, US"
                    # We need to parse this to get ASN and ISP separately
                    first_line = lines[0]
                    parts = first_line.split(' ', 1) # Split only on first space
                    if len(parts) > 1:
                        target_details["asn"] = parts[0].strip()
                        # Further parse the rest for ISP, handling various formats
                        isp_part = parts[1].split(' - ')[0].strip()
                        target_details["isp"] = isp_part
                
                console.print(f"[bold light_cyan]  [~] ASN: {target_details['asn']}[/bold light_cyan]")
                console.print(f"[bold light_cyan]  [~] ISP: {target_details['isp']}[/bold light_cyan]")
            else:
                console.print(f"[bold yellow][!] Could not retrieve ASN/ISP from Hackertarget for {target_details['ip_address']}. Response: {asn_isp_response.text.strip()}[/bold yellow]\n")
        else:
            console.print("[bold yellow][!] Skipping ASN/ISP lookup as IP address is not available.[/bold yellow]\n")

    except requests.exceptions.RequestException as e:
        escaped_e = escape(str(e))
        console.print(f"[bold red][!] ASN/ISP lookup failed: {escaped_e}. Check API access or internet connection, you imbecile![/bold red]\n")
    except Exception as e:
        escaped_e = escape(str(e))
        console.print(f"[bold red][!] Unexpected error during ASN/ISP lookup: {escaped_e}[/bold red]\n")

    # Display the full website info (truncated for brevity in console)
    console.print(f"\n[bold light_cyan]  [~] Html Website Info (first 1000 chars):[/bold light_cyan]")
    console.print(Panel(target_details["web_src_check"], title="[bold white]Website Content Snippet[/bold white]", border_style="green"))

    return target_details

# Main execution block for CLI or interactive use
if __name__ == "__main__":
    if len(sys.argv) > 1:
        target_url = sys.argv[1]
        console.print(f"[bold white]Analyzing target: {target_url}[/bold white]")
        analyze_target_full_info(target_url)
    else:
        console.print("[bold red]Usage: python3 <script_name>.py <target_url>[/bold red]")
        console.print("[bold white]Example: python3 analyze_target.py https://example.com[/bold white]")
        # For interactive testing:
        # target_url = console.input("[bold light_cyan]Enter Target URL to analyze: [/bold light_cyan]").strip()
        # if target_url:
        #     analyze_target_full_info(target_url)
        # else:
        #     console.print("[bold red]No URL provided, you useless piece of shit![/bold red]")
