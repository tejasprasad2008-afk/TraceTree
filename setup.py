from setuptools import setup, find_packages
from setuptools.command.install import install

class PostInstallMessage(install):
    def run(self):
        install.run(self)
        print("\n" + "="*60)
        print("  TraceTree (cascade-analyzer) installed successfully!")
        print("  To begin behavioral analysis, run: twig --help")
        print("="*60 + "\n")

setup(
    name="cascade-analyzer",
    version="1.0.0",
    description="Cascading Behavioral Propagation Analyzer for Python Packages",
    packages=find_packages(),
    py_modules=["cli"],
    package_data={
        "ml": ["model.skops", "metrics.json"],
    },
    install_requires=[
        "typer>=0.9.0",
        "rich>=13.4.0",
        "networkx>=3.0",
        "scikit-learn>=1.3.0",
        "fastapi>=0.100.0",
        "uvicorn>=0.23.0",
        "docker>=7.0.0",
        "google-cloud-storage>=2.10.0",
        "requests>=2.25.1",
        "skops>=0.12.0",
    ],
    entry_points={
        "console_scripts": [
            "twig=cli:app",
            "cascade-analyze=cli:deprecated_cascade_cli",
            "cascade-train=cli:deprecated_cascade_cli",
            "cascade-watch=cli:deprecated_cascade_cli",
            "cascade-check=cli:deprecated_cascade_cli",
            "cascade-scan=cli:deprecated_cascade_cli",
            "cascade-install-hook=cli:deprecated_cascade_cli",
            "cascade-uninstall-hook=cli:deprecated_cascade_cli",
            "cascade-dashboard=cli:deprecated_cascade_cli",
            "cascade-cve-sync=cli:deprecated_cascade_cli",
            "cascade-adaptive-npm=cli:deprecated_cascade_cli",
            "cascade-audit=cli:deprecated_cascade_cli",
        ],
    },
    cmdclass={
        'install': PostInstallMessage,
    },
)
