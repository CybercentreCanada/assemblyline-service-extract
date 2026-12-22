import os
import subprocess
import tempfile

from assemblyline.common.str_utils import safe_str
from assemblyline_v4_service.common.request import ServiceRequest
from assemblyline_v4_service.common.result import ResultTextSection


def extract_pst(request: ServiceRequest, working_directory, timeout, log):
    """Convert Outlook mailbox messages to EMLs for the normal extraction pipeline."""
    output_dir = tempfile.mkdtemp(prefix="pst_", dir=working_directory)
    command = [
        "readpst", "-e", "-t", "e", "-j", "0",
        "-o", output_dir, os.path.abspath(request.file_path),
    ]
    try:
        # Keep converter output out of memory for large mailboxes.
        with tempfile.TemporaryFile() as error_log:
            process = subprocess.run(
                command,
                stdout=subprocess.DEVNULL,
                stderr=error_log,
                timeout=timeout,
                check=False,
            )
            if process.returncode:
                error_log.seek(0)
                details = safe_str(error_log.read(4096))
                section = ResultTextSection("Outlook mailbox extraction failed", parent=request.result)
                section.add_line(f"readpst exited with status {process.returncode}.")
                if details:
                    section.add_line(details)
                return []
    except (OSError, subprocess.TimeoutExpired) as error:
        log.warning("Outlook mailbox extraction failed: %s", error)
        section = ResultTextSection("Outlook mailbox extraction failed", parent=request.result)
        section.add_line(safe_str(str(error)))
        return []

    children = []
    for directory, subdirectories, filenames in os.walk(output_dir):
        subdirectories.sort()
        for filename in sorted(filenames):
            path = os.path.join(directory, filename)
            if filename.lower().endswith(".eml") and os.path.isfile(path) and not os.path.islink(path):
                children.append([path, os.path.relpath(path, output_dir), "extract_pst"])

    # The existing submission pipeline enforces request.max_extracted.
    return children
