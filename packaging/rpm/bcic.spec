# Fedora package for bcic, built from this checkout: bash packaging/rpm/build.sh
Name:           bcic
Version:        1.0.0
Release:        1%{?dist}
Summary:        Boot Chain Integrity Checker (read-only)
License:        LicenseRef-AllRightsReserved
URL:            https://github.com/manasharma404/bcic
BuildArch:      noarch
Requires:       python3 >= 3.11, python3-cryptography, python3-pyyaml
Recommends:     tpm2-tools, mokutil, cryptsetup, fwupd, libnotify
Suggests:       python3-pywebview

# The code lives in /usr/lib/bcic, outside Python's own directories: no byte-compiling, no debuginfo.
%global debug_package %{nil}
%undefine __brp_python_bytecompile
%global __brp_mangle_shebangs %{nil}

%description
Checks how this Linux machine booted and whether that start can be trusted, explains every result
in plain words and in full detail, predicts what a Secure Boot update will do, and keeps a
tamper-evident record of every start. It only reads: firmware, TPM and disk encryption are never
changed.

%install
bash %{bcic_src}/packaging/install.sh %{buildroot}

%files
/usr/lib/bcic
/usr/bin/bcic
/usr/lib/systemd/system/bcic-collect.service
%config(noreplace) /etc/xdg/autostart/bcic-notify.desktop
/usr/share/man/man1/bcic.1.gz
%license /usr/share/licenses/bcic/COPYING
%doc /usr/share/doc/bcic

%changelog
* Tue Dec 01 2026 Mana Sharma and Gaurang Goel - 1.0.0-1
- First release.
