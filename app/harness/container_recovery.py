from __future__ import annotations

import asyncio
import logging
import subprocess
from typing import Any, Dict


logger = logging.getLogger(__name__)


class ContainerRecovery:

    def __init__(
        self,
        compose_file: str = "docker-compose.yml",
    ):
        self.compose_file = compose_file

    async def restart_service(
        self,
        service: str,
    ) -> Dict[str, Any]:

        command = [
            "docker",
            "compose",
            "-f",
            self.compose_file,
            "restart",
            service,
        ]

        try:

            process = await asyncio.create_subprocess_exec(
                *command,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )

            stdout, stderr = (
                await process.communicate()
            )

            return {
                "success": process.returncode == 0,
                "service": service,
                "exit_code": process.returncode,
                "stdout": stdout.decode(
                    errors="replace"
                ),
                "stderr": stderr.decode(
                    errors="replace"
                ),
            }

        except Exception as exc:

            logger.exception(
                "Container recovery failed"
            )

            return {
                "success": False,
                "service": service,
                "exit_code": None,
                "stdout": "",
                "stderr": str(exc),
            }

    async def recover(
        self,
        service: str,
        reason: str,
    ) -> Dict[str, Any]:

        result = await self.restart_service(
            service
        )

        return {
            "event": "CONTAINER_RECOVERY",
            "service": service,
            "reason": reason,
            **result,
        }