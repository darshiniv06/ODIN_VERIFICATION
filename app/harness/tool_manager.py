import subprocess
import time
import requests
import sys
import os
from typing import Optional
from app.config import settings

class ToolManager:
    _instance: Optional['ToolManager'] = None
    
    def __new__(cls):
        if cls._instance is None:
            cls._instance = super(ToolManager, cls).__new__(cls)
            cls._instance.process = None
            cls._instance.started_by_us = False
            cls._instance.status = "STOPPED"
        return cls._instance

    def check_api_health(self) -> str:
        """
        Pings the SQLMap REST API with Basic Authentication.
        Returns:
            "RUNNING": SQLMap is running and authorized (200 OK)
            "AUTH_ERROR": HTTP 401 Unauthorized (credentials problem)
            "STOPPED": Connection refused/unreachable
            "ERROR": Other HTTP error or exception
        """
        try:
            res = requests.get(
                f"{settings.SQLMAP_API_URL}/task/new",
                auth=(settings.SQLMAP_API_USERNAME, settings.SQLMAP_API_PASSWORD),
                timeout=2
            )
            if res.status_code == 200 and ("taskid" in res.json() or "task_id" in res.json()):
                # Clean up the task we just created to be nice
                try:
                    data = res.json()
                    task_id = data.get("taskid") or data.get("task_id")
                    if task_id:
                        requests.get(
                            f"{settings.SQLMAP_API_URL}/task/{task_id}/delete",
                            auth=(settings.SQLMAP_API_USERNAME, settings.SQLMAP_API_PASSWORD),
                            timeout=1
                        )
                except Exception:
                    pass
                return "RUNNING"
            elif res.status_code == 401:
                return "AUTH_ERROR"
            else:
                return "ERROR"
        except requests.exceptions.ConnectionError:
            return "STOPPED"
        except requests.exceptions.RequestException:
            return "ERROR"

    def _is_api_listening(self) -> bool:
        """Pings the SQLMap API to see if it responds to HTTP requests using Basic Auth."""
        return self.check_api_health() == "RUNNING"

    def start_sqlmap_api(self) -> str:
        """
        Launches the local bundled sqlmapapi.py process if not already running.
        Returns the final status: RUNNING, ERROR, AUTH_ERROR, or ALREADY_RUNNING.
        """
        health = self.check_api_health()
        
        # 1. If it's already running and healthy, reuse it
        if health == "RUNNING":
            self.status = "RUNNING"
            self.started_by_us = False
            print("[*] SQLMap API is already running and authenticated. Reusing existing instance.")
            return "ALREADY_RUNNING"
        
        # 2. If it's running but credentials mismatch, fail startup
        if health == "AUTH_ERROR":
            self.status = "AUTH_ERROR"
            print("[ERROR] SQLMap API is running on port, but credentials (Basic Auth) failed.")
            return "AUTH_ERROR"

        # 3. Check if the script exists
        if not settings.is_sqlmap_available():
            self.status = "ERROR"
            print(f"[ERROR] SQLMap API script not found at: {settings.SQLMAP_API_SCRIPT}")
            return "ERROR"

        self.status = "STARTING"
        print(f"[*] Starting SQLMap API process: {settings.SQLMAP_API_SCRIPT} -s --username {settings.SQLMAP_API_USERNAME} --password ********")

        try:
            # Construct command with credentials
            cmd = [
                sys.executable,
                str(settings.SQLMAP_API_SCRIPT),
                "-s",
                "-H", "127.0.0.1",
                "-p", "8775",
                "--username", settings.SQLMAP_API_USERNAME,
                "--password", settings.SQLMAP_API_PASSWORD
            ]
            
            # Start process in background
            creationflags = 0
            if sys.platform == "win32":
                creationflags = subprocess.CREATE_NO_WINDOW

            self.process = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                creationflags=creationflags
            )
            self.started_by_us = True

            # 4. Poll until SQLMap API is healthy or timeout is reached
            timeout = settings.TOOL_STARTUP_TIMEOUT
            start_time = time.time()
            while time.time() - start_time < timeout:
                current_health = self.check_api_health()
                if current_health == "RUNNING":
                    self.status = "RUNNING"
                    print(f"[OK] SQLMap API started successfully on {settings.SQLMAP_API_URL}")
                    return "RUNNING"
                elif current_health == "AUTH_ERROR":
                    self.status = "AUTH_ERROR"
                    print("[ERROR] SQLMap API started but authentication failed (credentials mismatch).")
                    self.stop_sqlmap_api()
                    return "AUTH_ERROR"
                
                # Check if process died early
                ret = self.process.poll()
                if ret is not None:
                    # Capture stdout/stderr errors
                    out, err = self.process.communicate()
                    self.status = "ERROR"
                    self.started_by_us = False
                    print(f"[ERROR] SQLMap API process terminated with exit code {ret}.")
                    if out:
                        print(f"SQLMap stdout:\n{out.strip()}")
                    if err:
                        print(f"SQLMap stderr:\n{err.strip()}")
                    return "ERROR"
                
                time.sleep(0.5)

            # Timeout reached without success
            print("[ERROR] SQLMap API failed to start within timeout.")
            self.status = "ERROR"
            self.stop_sqlmap_api()
            return "ERROR"

        except Exception as e:
            self.status = "ERROR"
            self.started_by_us = False
            print(f"[ERROR] Exception during SQLMap API process start: {e}")
            return "ERROR"

    def stop_sqlmap_api(self):
        """Terminates the SQLMap API process if started by us."""
        if not self.started_by_us or not self.process:
            return

        print("[*] Terminating SQLMap API process...")
        try:
            self.process.terminate()
            try:
                self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()
            print("[OK] SQLMap API process terminated cleanly.")
        except Exception as e:
            print(f"[ERROR] Error terminating SQLMap API process: {e}")
        finally:
            self.process = None
            self.started_by_us = False
            self.status = "STOPPED"

    def get_sqlmap_status(self) -> str:
        """
        Runs a live check and updates current status.
        """
        self.status = self.check_api_health()
        return self.status
