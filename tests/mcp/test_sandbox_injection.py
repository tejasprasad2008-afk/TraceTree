"""
Injection-safety tests for the MCP sandbox.

The old `_build_npm_server_command` / `_build_local_server_command` /
`_build_sandbox_script` helpers were removed when the sandbox moved to the
two-phase offline-detonation design, where the npm spec is shell-quoted via
`_shq` and all server arguments are passed to `docker run` as argv list
elements (never interpolated into a shell string). These tests exercise that
current surface: shell-quoting of untrusted specs and package-name resolution.
"""
import shlex

from mcp.sandbox import _shq, _npm_install_name


def test_shq_neutralizes_shell_metacharacters():
    malicious = "; touch /tmp/pwned"
    q = _shq(malicious)
    # Quoted form round-trips to exactly one argv token — the metacharacters
    # cannot break out of the argument into a second command.
    assert shlex.split(q) == [malicious]
    assert q == shlex.quote(malicious)
    # It must actually be quoted, not passed through bare.
    assert q != malicious


def test_shq_quotes_command_substitution_payloads():
    for payload in ("$(touch /tmp/x)", "`id`", "a b; rm -rf /", "&& curl evil"):
        q = _shq(payload)
        assert shlex.split(q) == [payload]


def test_npm_install_name_strips_version_keeps_scope():
    assert _npm_install_name("demo@1.2.3") == "demo"
    assert _npm_install_name("demo") == "demo"
    assert _npm_install_name("@scope/pkg@1.2.3") == "@scope/pkg"
    assert _npm_install_name("@scope/pkg") == "@scope/pkg"
    assert (
        _npm_install_name("@modelcontextprotocol/server-filesystem@0.6.2")
        == "@modelcontextprotocol/server-filesystem"
    )
    assert _npm_install_name("  left-pad@^1.3.0  ") == "left-pad"


if __name__ == "__main__":
    test_shq_neutralizes_shell_metacharacters()
    test_shq_quotes_command_substitution_payloads()
    test_npm_install_name_strips_version_keeps_scope()
    print("All tests passed!")
