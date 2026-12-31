# An organization's choices, as plain data, turned into a module. The data is a TOML file
# (or the same as an attribute set): `[rules.<id>]` with `level` and, where it allows more
# than the guide, `[rules.<id>.deviation]` with what it allows, `reason`, `decided-by` and
# `review-by`. All are defaults, so a site can still set its own. A site that sets any
# part of a deviation replaces all of it.
profile:
{ lib, ... }:
let
  data = if profile ? rules then profile else builtins.fromTOML (builtins.readFile profile);

  renamed = {
    decided-by = "decidedBy";
    review-by = "reviewBy";
  };
  deviation = lib.mapAttrs' (name: value: lib.nameValuePair (renamed.${name} or name) value);
in
{
  hardening.rules = lib.mapAttrs (
    _:
    lib.mapAttrs (name: value: lib.mkDefault (if name == "deviation" then deviation value else value))
  ) data.rules;
}
