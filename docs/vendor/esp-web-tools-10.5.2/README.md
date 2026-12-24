# Vendored: esp-web-tools 10.5.2

Complete, unmodified copy of `dist/web/` from the npm package
`esp-web-tools@10.5.2` (ESPHome project), plus its `LICENSE`
(Apache-2.0). The web bundle is self-contained: `install-button.js`
and its chunks only import relative `./*.js` files in this directory,
so the installer no longer loads code from a CDN (previously the
floating `esp-web-tools@10` from unpkg, without SRI).

Provenance: tarball `esp-web-tools-10.5.2.tgz` from
registry.npmjs.org, integrity verified before copying:

    sha512-i5qsHv1bnrb/9gmKEN7qIaDTMOMy6OctrgFVXStrU2s79erY2Z7IKydveNk0eDhQTarfwyR4eXspOUIF6kYawg==

To update: download the new exact version's tarball, verify its
registry integrity, replace this whole directory (chunks are
content-hashed; never mix files from two versions), rename the
directory to the new version, and update the `<script>` path in
`docs/index.html`. Do not edit the vendored files by hand.
