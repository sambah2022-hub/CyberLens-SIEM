import unittest
import tempfile

from pathlib import Path
from unittest.mock import patch

from monitoring.collector import LogCollector


class TestLogCollector(unittest.TestCase):

    def setUp(self):

        self.directory = tempfile.TemporaryDirectory()

        self.addCleanup(
            self.directory.cleanup
        )

        self.root = Path(
            self.directory.name
        )

        self.log_file = self.root / "test.log"

        self.log_file.write_text(
            "Existing security event\n",
            encoding="utf-8"
        )

        self.checkpoint_patch = patch(

            "monitoring.checkpoints.CHECKPOINT_FILE",

            self.root / "checkpoints.json"

        )

        self.checkpoint_patch.start()

        self.addCleanup(
            self.checkpoint_patch.stop
        )

        self.collector = LogCollector(

            self.log_file,

            start_from_end=True

        )

        self.collector.initialize()


    def append_log(self, content):

        with open(
            self.log_file,
            "ab"
        ) as file:

            file.write(
                content.encode("utf-8")
            )


    def test_collect_new_event(self):

        self.append_log(
            "New security event\n"
        )

        batch = self.collector.collect()

        self.assertEqual(

            batch["lines"],

            ["New security event"]

        )


    def test_checkpoint_prevents_reprocessing(self):

        self.append_log(
            "New authentication event\n"
        )

        batch = self.collector.collect()

        self.collector.acknowledge(batch)

        next_batch = self.collector.collect()

        self.assertEqual(
            next_batch["lines"],
            []
        )


    def test_incomplete_line(self):

        self.append_log(
            "Incomplete security"
        )

        batch = self.collector.collect()

        self.assertEqual(
            batch["lines"],
            []
        )

        self.append_log(
            " event\n"
        )

        batch = self.collector.collect()

        self.assertEqual(

            batch["lines"],

            ["Incomplete security event"]

        )


    def test_restart_preserves_checkpoint(self):

        self.append_log(
            "Processed event\n"
        )

        batch = self.collector.collect()

        self.collector.acknowledge(batch)

        restarted_collector = LogCollector(
            self.log_file
        )

        restarted_collector.initialize()

        self.append_log(
            "Event after restart\n"
        )

        batch = restarted_collector.collect()

        self.assertEqual(

            batch["lines"],

            ["Event after restart"]

        )


    def test_unacknowledged_batch_is_retained(self):

        self.append_log(
            "Pending security event\n"
        )

        first_batch = self.collector.collect()

        second_batch = self.collector.collect()

        self.assertEqual(

            first_batch["lines"],

            second_batch["lines"]

        )


if __name__ == "__main__":

    unittest.main()