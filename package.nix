# callPackage-style, so `.override { buildGoModule = …; }` swaps the Go.
{ lib, buildGoModule }:
buildGoModule {
  pname = "tsjit";
  version = "0-unstable-2026-12-29";
  src = lib.fileset.toSource {
    root = ./.;
    fileset = lib.fileset.unions [
      ./go.mod
      ./go.sum
      ./page/static
      (lib.fileset.fileFilter (f: f.hasExt "go") ./.)
    ];
  };
  vendorHash = "sha256-pAwgiKTjX7v/5QDzMfsXubyQyRt2Z6l3A78Y8+/vI+c=";
  subPackages = [ "cmd/tsjit" ];
  env.CGO_ENABLED = "0";
  # A check of their own, with the race detector.
  doCheck = false;
  meta = {
    description = "Just-in-time access for a tailnet, with a person's approval";
    homepage = "https://github.com/kradalby/tsjit";
    license = lib.licenses.eupl12;
    mainProgram = "tsjit";
  };
}
