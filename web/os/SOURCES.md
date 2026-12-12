# Operating system logos

64x64 transparent PNGs, embedded into the binary and served under `/assets/os/<id>.png`.
The logos are trademarks of their respective owners and are only used to identify the
operating system of a host.

| File | Source |
|---|---|
| `linux.png` | Wikimedia Commons, `Tux.svg` (Larry Ewing / The GIMP) |
| `nixos.png` | Wikimedia Commons, `Nix_snowflake.svg` (CC-BY-4.0) |
| `alma.png` | Wikimedia Commons, `AlmaLinux_Icon_Logo.svg` |
| `kali.png` | Wikimedia Commons, `Kali-dragon-icon.svg` |
| `zimaos.png` | zimaspace.com, ZimaOS app icon |
| `xcpng.png` | xcp-ng.org, logo mark (`assets/img/mainlogo.png`) |
| `dragonflybsd.png` | dragonflybsd.org (`images/small_logo.png`), white background made transparent |
| `esx.png` | Simple Icons `vmware`, cropped to the "vm" mark |
| `netbsd.png` | Simple Icons `netbsd`, flag only (wordmark removed) |
| `router.png`, `storage.png` | [Material Design Icons](https://pictogrammers.com/library/mdi/) `router` and `nas` (Apache-2.0) |
| `switch.png` | Rounded square with the Material Design Icons `swap-horizontal-bold` arrows cut out (Apache-2.0) |
| all others | [Simple Icons](https://simpleicons.org) (CC0, individual logos may carry their own license), rendered in the brand colour |

To add a logo, put `<os id>.png` here and list it in `OS_ICONS` in `src/web.rs`.
Operating systems without a logo get a coloured text badge.
