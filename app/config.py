import os
from pathlib import Path
from dotenv import load_dotenv

# Load .env file
env_path = Path(__file__).parent.parent / ".env"
load_dotenv(dotenv_path=env_path)

PROJECT_ROOT = Path(__file__).resolve().parent.parent

class Settings:
    EXECUTION_MODE: str = os.getenv("EXECUTION_MODE", "CONTROLLED_LAB")
    DATABASE_URL: str = os.getenv("DATABASE_URL", "sqlite:///./verifier.db")
    PORT: int = int(os.getenv("PORT", "8000"))
    
    # Security Harness Configuration
    TARGET_ALLOWLIST: list = [
        t.strip() for t in os.getenv(
            "TARGET_ALLOWLIST",
            "localhost,127.0.0.1,localhost:3000,localhost:4280,dvwa,dvwa:80,juice-shop,juice-shop:3000"
        ).split(",") if t.strip()
    ]
    TIMEOUT_SECONDS: int = int(os.getenv("TIMEOUT_SECONDS", "10"))
    MAX_REQUESTS_PER_VERIFICATION: int = int(os.getenv("MAX_REQUESTS_PER_VERIFICATION", "50"))
    ALLOW_PRIVATE_NETWORKS: bool = os.getenv("ALLOW_PRIVATE_NETWORKS", "false").lower() == "true"
    
    # Tool Config
    SQLMAP_API_URL: str = os.getenv("SQLMAP_API_URL", "http://127.0.0.1:8775")
    SQLMAP_API_USERNAME: str = os.getenv("SQLMAP_API_USERNAME", "admin")
    SQLMAP_API_PASSWORD: str = os.getenv("SQLMAP_API_PASSWORD", "admin")
    
    # Resolve tool paths relative to the PROJECT_ROOT
    SQLMAP_PATH: Path = (PROJECT_ROOT / os.getenv("SQLMAP_PATH", "tools/sqlmap")).resolve()
    SQLMAP_API_SCRIPT: Path = (PROJECT_ROOT / os.getenv("SQLMAP_API_SCRIPT", "tools/sqlmap/sqlmapapi.py")).resolve()
    
    # Dalfox executable: a PLAIN STRING (not force-resolved against
    # PROJECT_ROOT), matching WAPITI_PATH's convention -- the Docker image
    # apt-installs dalfox onto PATH (docker-compose.yml sets DALFOX_PATH=
    # "dalfox", a bare command name), while a bundled-binary layout can
    # still set a relative/absolute path here. Resolving a bare command
    # name against PROJECT_ROOT (the old behavior) produced a path like
    # "/app/dalfox" that never exists, which made is_dalfox_available()
    # return False even with dalfox correctly installed on PATH -- that
    # was a real bug, not a missing-binary situation.
    DALFOX_PATH: str = os.getenv("DALFOX_PATH", "dalfox")
    
    # Startup and Request Timeouts
    TOOL_STARTUP_TIMEOUT: int = int(os.getenv("TOOL_STARTUP_TIMEOUT", "30"))
    TOOL_REQUEST_TIMEOUT: int = int(os.getenv("TOOL_REQUEST_TIMEOUT", "300"))
    
    # AI Config
    # Local-first by design (see PROJECT_SPEC.md #9 "Why local"): zero external
    # data exfiltration during verification against a potentially sensitive
    # target. Gemini remains as an optional legacy fallback (set AI_PROVIDER=
    # gemini + GEMINI_API_KEY) but is no longer the default.
    AI_PROVIDER: str = os.getenv("AI_PROVIDER", "ollama")
    GEMINI_API_KEY: str = os.getenv("GEMINI_API_KEY", "")
    # qwen2.5:7b-instruct is the actual model this deployment runs. Note:
    # "qwen2.5:2b-instruct" is NOT a real published Ollama tag -- the
    # schema-flattening / few-shot / reject-retry prompt work in
    # app/ai/report_explainer.py and discrepancy_detector.py was written
    # defensively for a small local model and remains safe (and still
    # helpful for JSON adherence) even at 7B.
    OLLAMA_MODEL: str = os.getenv("OLLAMA_MODEL", "qwen2.5:7b-instruct")
    OLLAMA_HOST: str = os.getenv("OLLAMA_HOST", "http://localhost:11434")

    # Payload mutation pre-verification step (spec §9.1). Opt-in: off by
    # default so behavior/tests are unaffected unless explicitly enabled,
    # and because it depends on an Ollama/Gemini endpoint actually being
    # reachable, which this repo's tests must not assume.
    ENABLE_PAYLOAD_MUTATION: bool = os.getenv("ENABLE_PAYLOAD_MUTATION", "false").lower() == "true"

    # Container recovery: maps a target base URL (scheme://host[:port]) to the
    # docker-compose service name that should be restarted if the verifier
    # times out or the target stops responding mid-verification (spec §7).
    TARGET_SERVICE_MAP: dict = {
        t.split("=", 1)[0].strip(): t.split("=", 1)[1].strip()
        for t in os.getenv(
            "TARGET_SERVICE_MAP",
            # Both the pre-rewrite (127.0.0.1) and post-rewrite (service
            # name) forms are listed here, because container recovery can
            # be triggered against either: a finding's original raw_finding
            # metadata may still carry the 127.0.0.1 base in places, while
            # request.target_url (what _target_service_for actually looks
            # up against, in verification_orchestrator.py) is the
            # TARGET_HOST_REWRITE_MAP-rewritten "dvwa:80" / "juice-shop:3000"
            # form after Normalizer.normalize_finding runs. Keeping both
            # keys means container recovery resolves correctly either way.
            "http://127.0.0.1:3000=juice-shop,http://127.0.0.1:4280=dvwa,"
            "http://juice-shop:3000=juice-shop,http://dvwa:80=dvwa"
        ).split(",")
        if "=" in t
    }

    # Host-facing -> docker-compose-service-facing address rewrite (see
    # Normalizer.rewrite_target_host for the full "why"). Keyed by netloc
    # ("host:port") exactly as urlparse(...).netloc would produce it --
    # applied ONCE at ingestion time so every verifier downstream just sees
    # an address that's actually reachable from inside the aegis-app
    # container, regardless of what host:port the original scanner recorded
    # from the operator's machine.
    TARGET_HOST_REWRITE_MAP: dict = {
        t.split("=", 1)[0].strip(): t.split("=", 1)[1].strip()
        for t in os.getenv(
            "TARGET_HOST_REWRITE_MAP",
            "localhost:4280=dvwa:80,127.0.0.1:4280=dvwa:80,"
            "localhost:3000=juice-shop:3000,127.0.0.1:3000=juice-shop:3000"
        ).split(",")
        if "=" in t
    }

    # SQLi Verification Profile Settings
    SQLI_DEFAULT_MODE: str = os.getenv("SQLI_DEFAULT_MODE", "LITE")  # LITE, FULL, AUTO
    SQLI_AUTO_ESCALATE: bool = os.getenv("SQLI_AUTO_ESCALATE", "true").lower() == "true"
    SQLI_LITE_PROFILE: dict = {
        "profile": "LITE",
        "technique": "BEU",
        "level": 1,
        "risk": 1,
        "max_polls": 20,
        "poll_interval": 2
    }
    SQLI_FULL_PROFILE: dict = {
        "profile": "FULL",
        "technique": "BEUSTQ",
        "level": 2,
        "risk": 1,
        "max_polls": 35,
        "poll_interval": 2
    }

    # Set default wapiti path/executable name
    WAPITI_PATH: str = os.getenv("WAPITI_PATH", "wapiti")

    # 4th verifier: native reimplementation of loxs.py's LFI/Open-Redirect/
    # CRLF checks + SQLi/XSS corroboration (app/hubs/_loxs_impl.py). Pure
    # Python + requests, no external binary -- on by default.
    LOXS_ENABLED: bool = os.getenv("LOXS_ENABLED", "true").lower() == "true"
    # Cross-verifier corroboration (spec-adjacent novelty #1): after sqlmap/
    # dalfox reach TRUE_POSITIVE, run loxs's independent second check once
    # and bump confidence to CERTAIN on agreement. Off switch in case a
    # demo target is slow enough that the extra round-trip isn't worth it.
    ENABLE_CORROBORATION: bool = os.getenv("ENABLE_CORROBORATION", "true").lower() == "true"
    # PoC screenshot capture on confirmed XSS (novelty #4). Requires
    # selenium + a Chrome/Chromedriver -- best-effort, never blocks
    # verification if unavailable.
    ENABLE_POC_SCREENSHOTS: bool = os.getenv("ENABLE_POC_SCREENSHOTS", "true").lower() == "true"
    EVIDENCE_SCREENSHOT_DIR: Path = (PROJECT_ROOT / os.getenv("EVIDENCE_SCREENSHOT_DIR", "app/static/evidence_screenshots")).resolve()

    def is_sqlmap_available(self) -> bool:
        """Checks if the bundled SQLMap API python script exists."""
        return self.SQLMAP_API_SCRIPT.exists() and self.SQLMAP_API_SCRIPT.is_file()

    def is_dalfox_available(self) -> bool:
        """Checks if dalfox is runnable -- either on PATH (bare command
        name, e.g. Docker's apt-installed binary) or as a bundled
        relative/absolute path, same resolution shutil.which() and the
        shell both use. See DALFOX_PATH's comment for why this used to
        always return False in Docker."""
        import shutil
        return shutil.which(str(self.DALFOX_PATH)) is not None

    def is_wapiti_available(self) -> bool:
        """Checks if wapiti executable is available in PATH or system."""
        import shutil
        return shutil.which(self.WAPITI_PATH) is not None or shutil.which("wapiti.exe") is not None

settings = Settings()