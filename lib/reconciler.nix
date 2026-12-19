# samba-dc-reconcile: makes the running domain controller match the
# declared directory. It runs inside the DC's container, over the privileged ldapi socket.
#
# The package is py/samba_dc, built against the interpreter that Samba itself uses
# (python3 in nixpkgs). Samba's Python bindings (samba.samdb, samba.credentials,
# samba.auth, samba.param, and ldb) come from the Samba build, so they are not packaged
# here. The wrapper puts them on PYTHONPATH.
#
# Returns the command. passthru.interpreter is the Python that runs it, and
# passthru.sambaPythonPaths are the Samba site-packages paths the tests need to read a
# directory back with the same bindings.
{
  pkgs,
  samba,
}:

let
  inherit (pkgs) lib;

  python = pkgs.python3;

  # The release version, from the project's pyproject.toml.
  version = (builtins.fromTOML (builtins.readFile ../py/samba_dc/pyproject.toml)).project.version;

  # lib/samba.nix provides samba.passthru.pythonPaths: the site-packages directories of the
  # Samba build and of tdb's bindings.
  sambaPythonPaths = map toString samba.passthru.pythonPaths;
  sambaPythonPath = lib.concatStringsSep ":" sambaPythonPaths;

  package = python.pkgs.buildPythonPackage {
    build-system = [ python.pkgs.setuptools ];
    # The unit tests run from tests/reconciler-unit.nix, which needs no Samba.
    doCheck = false;
    meta = {
      description = "Makes a running Samba AD domain controller match the declared samba-nix directory";
      license = lib.licenses.mit;
      mainProgram = "samba-dc-reconcile";
    };
    pname = "samba-dc-reconcile";
    pyproject = true;
    pythonImportsCheck = [ "samba_dc.cli" ];
    src = ../py/samba_dc;
    inherit version;
  };

  # Samba's own modules import dnspython, cryptography and markdown, so the reconciler's
  # interpreter carries them too.
  interpreter = python.withPackages (ps: [
    package
    ps.cryptography
    ps.dnspython
    ps.markdown
  ]);
in
pkgs.runCommand "samba-dc-reconcile-${version}"
  {
    meta = {
      description = "Makes a running Samba AD domain controller match the declared samba-nix directory";
      license = lib.licenses.mit;
      mainProgram = "samba-dc-reconcile";
    };
    nativeBuildInputs = [ pkgs.makeWrapper ];
    passthru = {
      inherit interpreter sambaPythonPath sambaPythonPaths;
    };
  }
  ''
    mkdir -p $out/bin
    makeWrapper ${interpreter}/bin/python3 $out/bin/samba-dc-reconcile \
      --add-flags -m --add-flags samba_dc \
      --prefix PYTHONPATH : ${lib.escapeShellArg sambaPythonPath}
  ''
