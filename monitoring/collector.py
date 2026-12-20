import os

from pathlib import Path

from monitoring.checkpoints import (
    get_checkpoint,
    update_checkpoint
)


MAX_BATCH_BYTES = 1024 * 1024

ALLOWED_EXTENSIONS = {
    ".log",
    ".txt"
}


class LogCollector:

    def __init__(
        self,
        file_path,
        start_from_end=True
    ):

        self.file_path = Path(
            file_path
        ).resolve()

        self.start_from_end = start_from_end

        self.validate_file()


    # ========================================================
    # VALIDATE MONITORED FILE
    # ========================================================

    def validate_file(self):

        if not self.file_path.exists():

            raise FileNotFoundError(
                f"Log file not found: {self.file_path}"
            )

        if not self.file_path.is_file():

            raise ValueError(
                "Monitoring source must be a file."
            )

        if (
            self.file_path.suffix.lower()
            not in ALLOWED_EXTENSIONS
        ):

            raise ValueError(
                "Only LOG and TXT files are supported."
            )


    # ========================================================
    # IDENTIFY FILE
    # ========================================================

    def get_file_identity(self, stat):

        return {

            "device": stat.st_dev,

            "inode": stat.st_ino

        }


    # ========================================================
    # DETERMINE STARTING POSITION
    # ========================================================

    def get_start_position(
        self,
        stat,
        file_identity
    ):

        checkpoint = get_checkpoint(
            self.file_path
        )

        if checkpoint is None:

            if self.start_from_end:

                return stat.st_size

            return 0

        if (
            checkpoint.get("file_identity")
            != file_identity
        ):

            return 0

        position = checkpoint.get(
            "position",
            0
        )

        if type(position) is not int or position < 0:

            raise ValueError(
                "Invalid saved monitoring position."
            )

        # Detect file truncation

        if stat.st_size < position:

            return 0

        return position


    # ========================================================
    # INITIALIZE CHECKPOINT
    # ========================================================

    def initialize(self):

        self.validate_file()

        with open(
            self.file_path,
            "rb"
        ) as file:

            stat = os.fstat(
                file.fileno()
            )

            identity = self.get_file_identity(
                stat
            )

            position = self.get_start_position(
                stat,
                identity
            )

        update_checkpoint(

            self.file_path,

            position,

            identity

        )

        return position


    # ========================================================
    # COLLECT NEW COMPLETE LOG ENTRIES
    # ========================================================

    def collect(self):

        self.validate_file()

        with open(
            self.file_path,
            "rb"
        ) as file:

            stat = os.fstat(
                file.fileno()
            )

            identity = self.get_file_identity(
                stat
            )

            position = self.get_start_position(
                stat,
                identity
            )

            file.seek(position)

            content = file.read(
                MAX_BATCH_BYTES
            )

            if not content:

                return {

                    "lines": [],

                    "start_position": position,

                    "end_position": position,

                    "file_identity": identity

                }

            # Process only complete lines

            last_newline = content.rfind(b"\n")

            if last_newline == -1:

                if len(content) >= MAX_BATCH_BYTES:

                    raise ValueError(
                        "Log entry exceeds the maximum batch size."
                    )

                return {

                    "lines": [],

                    "start_position": position,

                    "end_position": position,

                    "file_identity": identity

                }

            complete_content = content[
                :last_newline + 1
            ]

            end_position = (
                position + len(complete_content)
            )

            decoded_content = complete_content.decode(

                "utf-8",

                errors="replace"

            )

            lines = [

                line

                for line in decoded_content.splitlines()

                if line.strip()

            ]

            return {

                "lines": lines,

                "start_position": position,

                "end_position": end_position,

                "file_identity": identity

            }


    # ========================================================
    # CONFIRM SUCCESSFUL PROCESSING
    # ========================================================

    def acknowledge(self, batch):

        update_checkpoint(

            self.file_path,

            batch["end_position"],

            batch["file_identity"]

        )