import glob
import os
import subprocess
import tempfile

from assemblyline.common.str_utils import safe_str
from assemblyline_v4_service.common.request import ServiceRequest
from assemblyline_v4_service.common.result import ResultTextSection


def extract_pst(request: ServiceRequest, working_directory, timeout, log):
    """Convert Outlook mailbox items to files (EML, VCF, ICS) for the normal extraction pipeline.

    Returns:
        A list of [path, name, extraction method] entries, one per converted item.
    """
    output_dir = tempfile.mkdtemp(prefix="pst_", dir=working_directory)
    command = ["readpst", "-e", "-D", "-j", "0", "-o", output_dir, os.path.abspath(request.file_path)]
    environment = None
    # readpst uses the current time for a few identifiers (e.g. DTSTAMP, MIME boundaries).
    # Forcing a specific time will allow two runs to produce consistent output.
    if faketime_libraries := glob.glob("/usr/lib/*/faketime/libfaketime.so.1"):
        environment = {**os.environ, "LD_PRELOAD": faketime_libraries[0], "FAKETIME": "2000-01-01 00:00:00"}

    interruption = None
    # Keep converter output out of memory for large mailboxes.
    with tempfile.TemporaryFile() as output_log:
        try:
            process = subprocess.run(
                command,
                stdout=output_log,
                stderr=subprocess.STDOUT,
                timeout=timeout,
                check=False,
                env=environment,
            )
        except OSError as error:
            log.warning("Outlook mailbox extraction failed: %s", error)
            section = ResultTextSection("Outlook mailbox extraction failed", parent=request.result)
            section.add_line(safe_str(str(error)))
            return []
        except subprocess.TimeoutExpired:
            request.partial()
            interruption = [f"readpst did not finish within {int(timeout)} seconds."]
        else:
            if process.returncode:
                interruption = [f"readpst exited with status {process.returncode}."]
                output_size = output_log.seek(0, os.SEEK_END)
                output_log.seek(max(output_size - 4096, 0))
                if details := safe_str(output_log.read()).strip():
                    interruption.append(f"...{details}" if output_size > 4096 else details)

    children = []
    newest = None
    newest_mtime = -1
    for directory, subdirectories, filenames in os.walk(output_dir):
        subdirectories.sort()
        for filename in sorted(filenames):
            path = os.path.join(directory, filename)
            if os.path.islink(path) or not os.path.isfile(path):
                continue
            child = [path, os.path.relpath(path, output_dir), "extract_pst"]
            children.append(child)
            mtime = os.stat(path).st_mtime_ns
            if mtime > newest_mtime:
                newest, newest_mtime = child, mtime

    if interruption:
        if children:
            # readpst was stopped mid-run, so the file it was writing at that moment is likely truncated.
            # It writes one file at a time, which makes the most recently modified one to ignore.
            children.remove(newest)
            interruption.append(
                f"{len(children)} item(s) were converted before the interruption and are extracted. "
                f"'{newest[1]}' was being written at that moment and is discarded as likely truncated."
            )
        section = ResultTextSection(
            "Outlook mailbox extraction incomplete" if children else "Outlook mailbox extraction failed",
            parent=request.result,
        )
        section.add_lines(interruption)

    return children
