from flask import Flask, render_template, request, jsonify
import dns.resolver
import socket
import ssl
from cryptography import x509
from datetime import datetime, timezone
import subprocess
import re
import requests
from concurrent.futures import ThreadPoolExecutor
import sys
import os

# Dynamic template folder path for PyInstaller binary compatibility
if getattr(sys, 'frozen', False):
    template_folder = os.path.join(sys._MEIPASS, 'templates')
    app = Flask(__name__, template_folder=template_folder)
else:
    app = Flask(__name__)

# Helper to query specific DNS records
def resolve_dns_records(target, record_type):
    try:
        answers = dns.resolver.resolve(target, record_type)
        return [str(rdata) for rdata in answers]
    except Exception:
        return []

# Helper to clean target to hostname
def clean_hostname(target):
    # Remove http/https scheme if present
    h = re.sub(r'^https?://', '', target, flags=re.IGNORECASE)
    # Split by / to remove path
    h = h.split('/')[0]
    # Split by : to remove port
    h = h.split(':')[0]
    # Strip whitespace
    return h.strip()

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/api/scan/dns', methods=['POST'])
def scan_dns():
    target = request.json.get('target')
    if not target:
        return jsonify({"error": "No target provided"}), 400
        
    hostname = clean_hostname(target)
    
    record_types = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA", "CAA"]
    dns_results = {}
    
    for rtype in record_types:
        dns_results[rtype] = resolve_dns_records(hostname, rtype)
        
    return jsonify({
        "status": "success",
        "hostname": hostname,
        "records": dns_results
    })

@app.route('/api/scan/ssl', methods=['POST'])
def scan_ssl():
    target = request.json.get('target')
    if not target:
        return jsonify({"error": "No target provided"}), 400
        
    hostname = clean_hostname(target)
    
    results = {
        "status": "error",
        "message": "Connection failed"
    }
    
    try:
        context = ssl.create_default_context()
        cert_bin = None
        verify_failed = False
        error_msg = ""
        tls_version = ""
        cipher_name = ""
        
        # 1. Try strict SSL context validation
        try:
            with socket.create_connection((hostname, 443), timeout=4) as sock:
                with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                    cert_bin = ssock.getpeercert(binary_form=True)
                    tls_version = ssock.version()
                    cipher_name = ssock.cipher()[0]
                    results["status"] = "valid"
        except Exception as strict_err:
            verify_failed = True
            error_msg = str(strict_err)
            
            # 2. Try unverified SSL context validation to pull cert details anyway
            try:
                unverified_context = ssl._create_unverified_context()
                with socket.create_connection((hostname, 443), timeout=4) as sock:
                    with unverified_context.wrap_socket(sock, server_hostname=hostname) as ssock:
                        cert_bin = ssock.getpeercert(binary_form=True)
                        tls_version = ssock.version()
                        cipher_name = ssock.cipher()[0]
                        results["status"] = "untrusted"
                        results["verification_error"] = error_msg
            except Exception as unverified_err:
                results["status"] = "error"
                results["message"] = f"SSL Connection failed: {unverified_err}"
                return jsonify(results)
        
        if cert_bin:
            cert = x509.load_der_x509_certificate(cert_bin)
            not_before = cert.not_valid_before_utc
            not_after = cert.not_valid_after_utc
            now = datetime.now(timezone.utc)
            days_left = (not_after - now).days
            
            # Formats DN objects into structured dictionaries
            def parse_dn(dn_obj):
                dn_dict = {}
                for attribute in dn_obj:
                    name = attribute.oid._name
                    name_key = name if name else attribute.oid.dotted_string
                    if name_key == "commonName": name_key = "Common Name (CN)"
                    elif name_key == "organizationName": name_key = "Organization (O)"
                    elif name_key == "organizationalUnitName": name_key = "Organizational Unit (OU)"
                    elif name_key == "countryName": name_key = "Country (C)"
                    elif name_key == "localityName": name_key = "Locality (L)"
                    elif name_key == "stateOrProvinceName": name_key = "State/Province (ST)"
                    dn_dict[name_key] = attribute.value
                return dn_dict

            # Extract Subject Alternative Names
            sans = []
            try:
                san_ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
                sans = san_ext.value.get_values_for_type(x509.DNSName)
            except Exception:
                pass

            # Signature Algorithm
            sig_alg = cert.signature_algorithm_oid._name or cert.signature_algorithm_oid.dotted_string
            
            # Serial Number in formatted Hex
            serial_hex = f"{cert.serial_number:X}"
            if len(serial_hex) % 2 != 0:
                serial_hex = "0" + serial_hex
            serial_formatted = ":".join(serial_hex[i:i+2] for i in range(0, len(serial_hex), 2))

            results.update({
                "subject": parse_dn(cert.subject),
                "issuer": parse_dn(cert.issuer),
                "subject_raw": cert.subject.rfc4514_string(),
                "issuer_raw": cert.issuer.rfc4514_string(),
                "valid_from": not_before.strftime('%Y-%m-%d %H:%M:%S UTC'),
                "valid_until": not_after.strftime('%Y-%m-%d %H:%M:%S UTC'),
                "days_left": days_left,
                "serial_number": serial_formatted,
                "signature_algorithm": sig_alg,
                "sans": sans[:40],
                "tls_version": tls_version,
                "cipher": cipher_name,
                "expired": now > not_after
            })
            
            if verify_failed and results["status"] == "untrusted":
                if now > not_after:
                    results["status"] = "expired"
                    results["message"] = "The certificate is expired."
                else:
                    results["message"] = f"Certificate untrusted/invalid chain: {error_msg}"
            else:
                results["message"] = "Certificate is valid and trusted."
                
    except Exception as e:
        results["status"] = "error"
        results["message"] = f"SSL scan error: {str(e)}"
        
    return jsonify(results)

@app.route('/api/scan/security', methods=['POST'])
def scan_security():
    target = request.json.get('target')
    if not target:
        return jsonify({"error": "No target provided"}), 400
        
    hostname = clean_hostname(target)
    
    # 1. DNS SPF & DMARC
    spf_records = []
    dmarc_records = []
    
    try:
        txt_records = resolve_dns_records(hostname, "TXT")
        for txt in txt_records:
            if "v=spf1" in txt:
                spf_records.append(txt)
    except Exception:
        pass
        
    try:
        dmarc_txt = resolve_dns_records(f"_dmarc.{hostname}", "TXT")
        dmarc_records = dmarc_txt
    except Exception:
        pass
        
    # SPF Analysis
    spf_analysis = {
        "present": len(spf_records) > 0,
        "records": spf_records,
        "status": "pass" if len(spf_records) > 0 else "missing",
        "warnings": []
    }
    if spf_records:
        record = spf_records[0]
        if "+all" in record:
            spf_analysis["warnings"].append("SPF contains '+all' (Any host can send on your behalf).")
            spf_analysis["status"] = "warning"
        elif "?all" in record:
            spf_analysis["warnings"].append("SPF contains '?all' (Neutral policy, emails aren't verified strictly).")
            spf_analysis["status"] = "warning"
        elif "~all" in record:
            # SoftFail is commonly recommended alongside DMARC
            pass
        elif "-all" in record:
            # HardFail is strict and good
            pass
        else:
            spf_analysis["warnings"].append("SPF lacks standard fallback policy (e.g., -all or ~all).")
            spf_analysis["status"] = "warning"

    # DMARC Analysis
    dmarc_analysis = {
        "present": len(dmarc_records) > 0,
        "records": dmarc_records,
        "status": "pass" if len(dmarc_records) > 0 else "missing",
        "policy": "none",
        "warnings": []
    }
    if dmarc_records:
        record = dmarc_records[0]
        policy_match = re.search(r'\bp=([^;\s]+)', record)
        if policy_match:
            p_val = policy_match.group(1).lower()
            dmarc_analysis["policy"] = p_val
            if p_val == "none":
                dmarc_analysis["warnings"].append("DMARC policy 'p=none' only monitors. Consider setting to 'quarantine' or 'reject'.")
                dmarc_analysis["status"] = "warning"
        else:
            dmarc_analysis["warnings"].append("DMARC policy is missing the 'p' policy tag.")
            dmarc_analysis["status"] = "warning"

    # 2. HTTP Security Headers
    http_analysis = {
        "status": "unknown",
        "url": f"https://{hostname}",
        "headers": {},
        "security_headers": {
            "Strict-Transport-Security": {"present": False, "value": None, "score": 20, "status": "missing"},
            "Content-Security-Policy": {"present": False, "value": None, "score": 25, "status": "missing"},
            "X-Frame-Options": {"present": False, "value": None, "score": 15, "status": "missing"},
            "X-Content-Type-Options": {"present": False, "value": None, "score": 15, "status": "missing"},
            "Referrer-Policy": {"present": False, "value": None, "score": 15, "status": "missing"},
            "Permissions-Policy": {"present": False, "value": None, "score": 10, "status": "missing"}
        },
        "server": None,
        "warnings": [],
        "security_score": 0
    }
    
    try:
        headers = {
            'User-Agent': 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36'
        }
        # Fetch HTTPS headers (timeout 5s)
        response = requests.get(f"https://{hostname}", headers=headers, timeout=5, allow_redirects=True)
        http_analysis["status"] = "success"
        http_analysis["url"] = response.url
        
        resp_headers = {k.title(): v for k, v in response.headers.items()}
        http_analysis["headers"] = {k: v for k, v in resp_headers.items() if k.lower() not in ["set-cookie"]}
        http_analysis["server"] = resp_headers.get("Server")
        
        if http_analysis["server"]:
            if "/" in http_analysis["server"] or any(c.isdigit() for c in http_analysis["server"]):
                http_analysis["warnings"].append("Server banner discloses technology version details.")
                
        sec_h = http_analysis["security_headers"]
        
        # HSTS
        if "Strict-Transport-Security" in resp_headers:
            val = resp_headers["Strict-Transport-Security"]
            sec_h["Strict-Transport-Security"].update({"present": True, "value": val, "status": "good"})
            if "max-age=0" in val:
                sec_h["Strict-Transport-Security"].update({"status": "warning", "score": 5})
                http_analysis["warnings"].append("HSTS max-age is set to 0, which disables HTTPS redirection protection.")
        else:
            sec_h["Strict-Transport-Security"]["score"] = 0
            
        # CSP
        if "Content-Security-Policy" in resp_headers:
            val = resp_headers["Content-Security-Policy"]
            sec_h["Content-Security-Policy"].update({"present": True, "value": val, "status": "good"})
            if "unsafe-inline" in val or "unsafe-eval" in val:
                sec_h["Content-Security-Policy"].update({"status": "warning", "score": 15})
                http_analysis["warnings"].append("CSP uses 'unsafe-inline' or 'unsafe-eval' which allows script execution injection.")
        else:
            sec_h["Content-Security-Policy"]["score"] = 0
            
        # X-Frame-Options
        if "X-Frame-Options" in resp_headers:
            sec_h["X-Frame-Options"].update({"present": True, "value": resp_headers["X-Frame-Options"], "status": "good"})
        else:
            sec_h["X-Frame-Options"]["score"] = 0
            
        # X-Content-Type-Options
        if "X-Content-Type-Options" in resp_headers:
            val = resp_headers["X-Content-Type-Options"]
            sec_h["X-Content-Type-Options"].update({"present": True, "value": val, "status": "good"})
            if "nosniff" not in val.lower():
                sec_h["X-Content-Type-Options"].update({"status": "warning", "score": 5})
                http_analysis["warnings"].append("X-Content-Type-Options is not set to 'nosniff'.")
        else:
            sec_h["X-Content-Type-Options"]["score"] = 0
            
        # Referrer-Policy
        if "Referrer-Policy" in resp_headers:
            val = resp_headers["Referrer-Policy"]
            sec_h["Referrer-Policy"].update({"present": True, "value": val, "status": "good"})
            if "unsafe-url" in val.lower():
                sec_h["Referrer-Policy"].update({"status": "warning", "score": 5})
                http_analysis["warnings"].append("Referrer-Policy is configured as 'unsafe-url'.")
        else:
            sec_h["Referrer-Policy"]["score"] = 0
            
        # Permissions-Policy
        if "Permissions-Policy" in resp_headers:
            sec_h["Permissions-Policy"].update({"present": True, "value": resp_headers["Permissions-Policy"], "status": "good"})
        else:
            sec_h["Permissions-Policy"]["score"] = 0
            
        # Total security headers score
        http_analysis["security_score"] = sum(h.get("score", 0) for h in sec_h.values())
        
    except Exception as e:
        http_analysis["status"] = "error"
        http_analysis["warnings"].append(f"HTTP headers verification failed: {e}")
        # Reset scores to 0
        for h in http_analysis["security_headers"].values():
            h["score"] = 0
            
    return jsonify({
        "status": "success",
        "spf": spf_analysis,
        "dmarc": dmarc_analysis,
        "http": http_analysis
    })

@app.route('/api/scan/ping', methods=['POST'])
def scan_ping():
    target = request.json.get('target')
    if not target:
        return jsonify({"error": "No target provided"}), 400
        
    hostname = clean_hostname(target)
    
    results = {
        "status": "error",
        "output": "",
        "min": "N/A",
        "avg": "N/A",
        "max": "N/A",
        "stddev": "N/A",
        "packet_loss": "100%"
    }
    
    try:
        # Executes ping count 4, wait timeout 2000ms
        process = subprocess.run(
            ["ping", "-c", "4", "-W", "2000", hostname],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=10
        )
        
        output = process.stdout
        results["output"] = output
        
        if process.returncode == 0 or "packet loss" in output:
            results["status"] = "success"
            
            # Parses packet loss percentage
            loss_match = re.search(r'([\d.]+)%\s+packet\s+loss', output)
            if loss_match:
                results["packet_loss"] = f"{loss_match.group(1)}%"
                
            # Parses RTT statistics from macOS ping format
            rtt_match = re.search(r'round-trip\s+min/avg/max/stddev\s+=\s+([\d.]+)/([\d.]+)/([\d.]+)/([\d.]+)\s+ms', output)
            if rtt_match:
                results["min"] = f"{rtt_match.group(1)} ms"
                results["avg"] = f"{rtt_match.group(2)} ms"
                results["max"] = f"{rtt_match.group(3)} ms"
                results["stddev"] = f"{rtt_match.group(4)} ms"
            else:
                # Alternative parse (e.g. if running in slightly different environment)
                rtt_match_alt = re.search(r'min/avg/max/(?:stddev|mdev)\s+=\s+([\d.]+)/([\d.]+)/([\d.]+)/([\d.]+)\s+ms', output)
                if rtt_match_alt:
                    results["min"] = f"{rtt_match_alt.group(1)} ms"
                    results["avg"] = f"{rtt_match_alt.group(2)} ms"
                    results["max"] = f"{rtt_match_alt.group(3)} ms"
                    results["stddev"] = f"{rtt_match_alt.group(4)} ms"
        else:
            results["message"] = "Host unreachable or invalid target name."
    except subprocess.TimeoutExpired:
        results["message"] = "Ping query timed out."
    except Exception as e:
        results["message"] = f"Ping system error: {str(e)}"
        
    return jsonify(results)

# Ports to scan
COMMON_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    3306: "MySQL",
    3389: "RDP",
    8080: "HTTP-Alt"
}

def check_port_open(hostname, port):
    try:
        with socket.create_connection((hostname, port), timeout=1.0) as sock:
            return port, True
    except Exception:
        return port, False

@app.route('/api/scan/ports', methods=['POST'])
def scan_ports():
    target = request.json.get('target')
    if not target:
        return jsonify({"error": "No target provided"}), 400
        
    hostname = clean_hostname(target)
    
    results = {
        "status": "success",
        "ports": []
    }
    
    # Run port scanning concurrently via ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=len(COMMON_PORTS)) as executor:
        futures = [executor.submit(check_port_open, hostname, port) for port in COMMON_PORTS.keys()]
        for future in futures:
            port, open_state = future.result()
            results["ports"].append({
                "port": port,
                "service": COMMON_PORTS[port],
                "status": "open" if open_state else "closed"
            })
            
    # Sort port list numerically
    results["ports"].sort(key=lambda x: x["port"])
    
    return jsonify(results)

@app.route('/api/export', methods=['POST'])
def export_report():
    data = request.json
    target = data.get("target")
    results = data.get("results")
    
    if not target or not results:
        return jsonify({"error": "Missing target or results"}), 400
        
    try:
        # Resolve user's local Downloads folder path
        downloads_dir = os.path.expanduser("~/Downloads")
        os.makedirs(downloads_dir, exist_ok=True)
        
        # Format filename
        date_str = datetime.now().strftime('%Y-%m-%d')
        filename = f"netscanner-{target}-{date_str}.json"
        filepath = os.path.join(downloads_dir, filename)
        
        import json
        with open(filepath, 'w', encoding='utf-8') as f:
            json.dump(results, f, indent=2, ensure_ascii=False)
            
        return jsonify({
            "status": "success",
            "filepath": filepath,
            "filename": filename
        })
    except Exception as e:
        return jsonify({"error": f"Failed to save file: {str(e)}"}), 500

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=True)
