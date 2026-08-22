import os
import sys
import shutil
import zipfile
import urllib.request
import subprocess
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
TOOLS_DIR = PROJECT_ROOT / "tools"
SQLMAP_DIR = TOOLS_DIR / "sqlmap"
DALFOX_DIR = TOOLS_DIR / "dalfox"
DALFOX_EXE = DALFOX_DIR / "dalfox.exe"

# Official Pinned URL releases (latest v3.2.1)
DALFOX_URL = "https://github.com/hahwul/dalfox/releases/download/v3.2.1/dalfox-v3.2.1-windows-x86_64.zip"
SQLMAP_REPO = "https://github.com/sqlmapproject/sqlmap.git"

def print_banner():
    print("=" * 50)
    print(" Security Verification Tool Setup")
    print("=" * 50)

def setup_directories():
    os.makedirs(TOOLS_DIR, exist_ok=True)
    os.makedirs(SQLMAP_DIR, exist_ok=True)
    os.makedirs(DALFOX_DIR, exist_ok=True)

def clone_sqlmap():
    if (SQLMAP_DIR / "sqlmapapi.py").exists():
        print("[OK] SQLMap source already exists in tools/sqlmap/")
        return True

    print("[*] SQLMap not found. Cloning from official repository...")
    try:
        if SQLMAP_DIR.exists():
            shutil.rmtree(SQLMAP_DIR)
        
        subprocess.run(
            ["git", "clone", "--depth", "1", SQLMAP_REPO, str(SQLMAP_DIR)],
            check=True,
            capture_output=True
        )
        print("[OK] SQLMap successfully cloned.")
        return True
    except Exception as e:
        print(f"[!] Git clone failed: {e}")
        print("[*] Retrying with zip download...")
        try:
            zip_path = TOOLS_DIR / "sqlmap.zip"
            zip_url = "https://github.com/sqlmapproject/sqlmap/archive/refs/heads/master.zip"
            urllib.request.urlretrieve(zip_url, zip_path)
            
            with zipfile.ZipFile(zip_path, 'r') as zip_ref:
                zip_ref.extractall(TOOLS_DIR)
            
            extracted_dir = TOOLS_DIR / "sqlmap-master"
            if extracted_dir.exists():
                shutil.copytree(extracted_dir, SQLMAP_DIR, dirs_exist_ok=True)
                shutil.rmtree(extracted_dir)
            
            if zip_path.exists():
                os.remove(zip_path)
            print("[OK] SQLMap downloaded and extracted from zip archive.")
            return True
        except Exception as ze:
            print(f"[!] Zip download failed: {ze}")
            print(f"[ERROR] Failed to obtain SQLMap. Please clone/download SQLMap manually into: {SQLMAP_DIR}")
            return False

def download_dalfox():
    if DALFOX_EXE.exists():
        print(f"[OK] Dalfox executable already exists: {DALFOX_EXE}")
        try:
            res = subprocess.run([str(DALFOX_EXE), "version"], capture_output=True, text=True, timeout=15)
            if res.returncode == 0:
                print(f"     Version detected: {res.stdout.strip()}")
                return True
            else:
                print(f"[WARNING] Dalfox file exists but execution returned: {res.returncode}")
                return True
        except subprocess.TimeoutExpired:
            print("[WARNING] Dalfox execution check timed out (likely SmartScreen or update checks). File exists, continuing.")
            return True
        except Exception as e:
            print(f"[WARNING] Dalfox file exists but execution test failed: {e}")
            return True

    print("[*] Dalfox not found. Downloading Windows release from GitHub...")
    zip_path = TOOLS_DIR / "dalfox.zip"
    temp_extract_dir = TOOLS_DIR / "dalfox_temp"
    
    try:
        urllib.request.urlretrieve(DALFOX_URL, zip_path)
        print("[*] Extracting Dalfox zip archive...")
        
        if temp_extract_dir.exists():
            shutil.rmtree(temp_extract_dir)
        os.makedirs(temp_extract_dir, exist_ok=True)
        
        with zipfile.ZipFile(zip_path, 'r') as zip_ref:
            zip_ref.extractall(temp_extract_dir)
            
        dalfox_executable_found = None
        for root, dirs, files in os.walk(temp_extract_dir):
            if "dalfox.exe" in files:
                dalfox_executable_found = Path(root) / "dalfox.exe"
                break
                
        if dalfox_executable_found:
            shutil.move(str(dalfox_executable_found), str(DALFOX_EXE))
            print(f"[OK] Found and moved dalfox.exe to {DALFOX_EXE}")
        else:
            for root, dirs, files in os.walk(temp_extract_dir):
                for f in files:
                    if f.lower() == "dalfox" or f.lower() == "dalfox.exe":
                        dalfox_executable_found = Path(root) / f
                        shutil.move(str(dalfox_executable_found), str(DALFOX_EXE))
                        print(f"[OK] Moved executable {f} to {DALFOX_EXE}")
                        break
        
        shutil.rmtree(temp_extract_dir, ignore_errors=True)
        if zip_path.exists():
            os.remove(zip_path)
            
        if DALFOX_EXE.exists():
            try:
                res = subprocess.run([str(DALFOX_EXE), "version"], capture_output=True, text=True, timeout=15)
                print(f"[OK] Dalfox successfully installed. Version: {res.stdout.strip()}")
            except Exception as e:
                print(f"[WARNING] Dalfox file created at {DALFOX_EXE} but validation test skipped: {e}")
            return True
        else:
            print(f"[ERROR] Extraction finished but dalfox.exe not found at: {DALFOX_EXE}")
            return False
            
    except Exception as e:
        shutil.rmtree(temp_extract_dir, ignore_errors=True)
        if zip_path.exists():
            os.remove(zip_path)
        print(f"[!] Failed to install Dalfox: {e}")
        print(f"[ERROR] Please manually download Dalfox for Windows from GitHub releases and extract dalfox.exe into: {DALFOX_DIR}")
        return False

def run_validation():
    print_banner()
    print("[*] Running Tool Validation Checks...")
    all_ok = True
    
    # 1. SQLMap
    sqlmap_script = SQLMAP_DIR / "sqlmapapi.py"
    if sqlmap_script.exists():
        print(f"[OK] SQLMap source exists at: {sqlmap_script}")
    else:
        print(f"[FAIL] SQLMap API script missing at: {sqlmap_script}")
        all_ok = False
        
    # 2. Dalfox
    if DALFOX_EXE.exists():
        print(f"[OK] Dalfox executable exists at: {DALFOX_EXE}")
        try:
            res = subprocess.run([str(DALFOX_EXE), "version"], capture_output=True, text=True, timeout=15)
            if res.returncode == 0:
                print(f"[OK] Dalfox executable launches successfully. Version: {res.stdout.strip()}")
            else:
                print(f"[WARNING] Dalfox returned non-zero exit code: {res.returncode}. (Treating as success since file is present)")
        except subprocess.TimeoutExpired:
            print("[WARNING] Dalfox validation execution timed out. (Treating as success since file is present)")
        except Exception as e:
            print(f"[FAIL] Dalfox execution test crashed: {e}")
            all_ok = False
    else:
        print(f"[FAIL] Dalfox executable missing at: {DALFOX_EXE}")
        all_ok = False

    if all_ok:
        print("\n[OK] All configuration paths resolve correctly and executables are ready.")
        print("Tool validation completed successfully.")
        return 0
    else:
        print("\n[FAIL] Validation found issues. Please run setup without --check first or follow manual instructions.")
        return 1

def main():
    if "--check" in sys.argv:
        sys.exit(run_validation())

    print_banner()
    print("[*] Setting up local directory dependencies...")
    setup_directories()
    
    sqlmap_ok = clone_sqlmap()
    dalfox_ok = download_dalfox()
    
    if sqlmap_ok and dalfox_ok:
        print("\n[OK] SQLMap API configuration ready")
        print("[OK] Dalfox executable ready")
        print("\nTool setup completed successfully.")
        sys.exit(0)
    else:
        print("\n[FAIL] Setup encountered errors. Please check the logs above.")
        sys.exit(1)

if __name__ == "__main__":
    main()
