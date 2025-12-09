import os
import json
import subprocess
import sys
from datetime import datetime
from pathlib import Path

# ------------------------------
# MAIN FUNCTION FOR ADK TOOL
# ------------------------------





def subdomain_discovery_tool(domain: str) -> dict:
    """
    ADK Tool: Subdomain Discovery using Subfinder + Knockpy
    Returns JSON output instead of printing to console.
    """
    # USE STDERR FOR LOGGING, NOT STDOUT
    print(f"Running subdomain discovery for domain: {domain}", file=sys.stderr)
    
    class SubdomainDiscovery:
        def __init__(self, domain):
            self.domain = domain
            self.results = {
                "subfinder": set(),
                "knockpy": set(),
                "combined": set()
            }
            self.output_dir = f"results_{self.domain}_{datetime.now().strftime('%Y%m%d_%H%M%S')}"

        def setup_output_dir(self):
            Path(self.output_dir).mkdir(parents=True, exist_ok=True)
            print(f"Created output directory: {self.output_dir}", file=sys.stderr)

        def check_tools(self):
            tools = {
                "subfinder": ["subfinder", "-version"],
                "knockpy": ["knockpy", "--version"]
            }

            missing = []
            for tool, cmd in tools.items():
                try:
                    subprocess.run(cmd, capture_output=True, timeout=5)
                    print(f"✓ {tool} found", file=sys.stderr)
                except Exception:
                    missing.append(tool)
                    print(f"✗ {tool} not found", file=sys.stderr)

            return missing

        def run_subfinder(self):
            print("Running Subfinder...", file=sys.stderr)
            output_file = os.path.join(self.output_dir, "subfinder.txt")

            cmd = [
                "subfinder", "-d", self.domain,
                "-all", "-recursive", "-o", output_file, "-json", "-silent"
            ]

            try:
                result = subprocess.run(cmd, capture_output=True, text=True, timeout=600)

                # Parse JSON from stdout
                for line in result.stdout.split("\n"):
                    try:
                        data = json.loads(line)
                        host = data.get("host")
                        if host:
                            self.results["subfinder"].add(host)
                            self.results["combined"].add(host)
                    except:
                        pass

                # Parse text output file
                if os.path.exists(output_file):
                    for line in open(output_file):
                        s = line.strip()
                        if s:
                            self.results["subfinder"].add(s)
                            self.results["combined"].add(s)

                print(f"Subfinder found {len(self.results['subfinder'])} subdomains", file=sys.stderr)
                return True

            except Exception as e:
                print(f"Subfinder error: {e}", file=sys.stderr)
                return False

        def run_knockpy(self):
            print("Running Knockpy...", file=sys.stderr)
            try:
                original_dir = os.getcwd()
                os.chdir(self.output_dir)

                cmd = ["knockpy", self.domain]
                subprocess.run(cmd, capture_output=True, text=True, timeout=600)

                # Collect result files
                import glob
                files = glob.glob(f"{self.domain}_*.json") + glob.glob(f"{self.domain}_*.txt")

                for f in files:
                    if f.endswith(".json"):
                        try:
                            data = json.load(open(f))
                            for sub in data.keys():
                                if sub != self.domain:
                                    self.results["knockpy"].add(sub)
                                    self.results["combined"].add(sub)
                        except:
                            pass

                    elif f.endswith(".txt"):
                        for line in open(f):
                            s = line.strip()
                            if s and s != self.domain:
                                self.results["knockpy"].add(s)
                                self.results["combined"].add(s)

                os.chdir(original_dir)
                print(f"Knockpy found {len(self.results['knockpy'])} subdomains", file=sys.stderr)
                return True

            except Exception as e:
                print(f"Knockpy error: {e}", file=sys.stderr)
                try:
                    os.chdir(original_dir)
                except:
                    pass
                return False

    # ---------------------------
    # RUNNING THE FULL PROCESS
    # ---------------------------

    domain = (
        domain.replace("http://", "")
              .replace("https://", "")
              .replace("www.", "")
              .split("/")[0]
              .strip()
    )

    scanner = SubdomainDiscovery(domain)
    scanner.setup_output_dir()

    missing = scanner.check_tools()
    if missing:
        return {
            "error": True,
            "message": f"Missing tools: {', '.join(missing)}",
            "install_hint": "Install using: sudo apt install subfinder knockpy"
        }

    scanner.run_subfinder()
    scanner.run_knockpy()

    combined_results = sorted(scanner.results["combined"])

    summary = {
        "domain": domain,
        "output_dir": scanner.output_dir,
        "subfinder_count": len(scanner.results["subfinder"]),
        "knockpy_count": len(scanner.results["knockpy"]),
        "total_unique": len(combined_results),
    }

    print(f"Discovery complete: {len(combined_results)} unique subdomains found", file=sys.stderr)

    return {
        "error": False,
        "summary": summary,
        "all_subdomains": combined_results
    }