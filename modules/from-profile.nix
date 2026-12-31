# An organization's choices, as plain data, turned into a module. The data is a TOML file
# (or the same as an attribute set): `[rules.<id>]` with `level`, `allowed` and, where it
# allows more than the guide, `[rules.<id>.deviation]` with `reason`, `decided-by` and
# `review-by`. All are defaults, so a site can still set its own.
profile:
{ lib, ... }:
let
  data = if profile ? rules then profile else builtins.fromTOML (builtins.readFile profile);

  deviation =
    id: given:
    let
      need = name: given.${name} or (throw "hardening profile: ${id}: a deviation needs `${name}`");
    in
    {
      reason = need "reason";
      decidedBy = need "decided-by";
      reviewBy = need "review-by";
    };
in
{
  hardening.rules = lib.mapAttrs (
    id:
    lib.mapAttrs (
      name: value: lib.mkDefault (if name == "deviation" then deviation id value else value)
    )
  ) data.rules;
}
