"""Copy canonical contract data into the wheel without a second source tree."""

from pathlib import Path

from setuptools import setup
from setuptools.command.build_py import build_py


class BuildContracts(build_py):
    def run(self):
        super().run()
        root = Path(__file__).resolve().parent
        for directory, suffix in (("schemas", "schema"), ("examples", "example")):
            target = Path(self.build_lib) / "ihat_identity_contracts" / directory
            self.mkpath(str(target))
            for source in sorted((root / directory).glob(f"*-v1.{suffix}.json")):
                self.copy_file(str(source), str(target / source.name))


setup(cmdclass={"build_py": BuildContracts})
