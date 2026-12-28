# Built in CI from the release tarball (a static binary): rpmbuild -bb --define "_sourcedir $PWD/dist" pahara.spec
%global debug_package %{nil}
Name:           pahara
Version:        %(echo %{ver} | tr - "~")
Release:        1
Summary:        Light security agent: scheduled audit, live watch, careful response
License:        Apache-2.0
URL:            https://github.com/ihashib/pahara
Source0:        pahara-%{ver}-%{_arch}.tar.gz
Recommends:     audit
Recommends:     nftables
Suggests:       rsyslog
Suggests:       fwupd
%{?systemd_requires}

%description
Audits the machine on a schedule (break-in signs, vulnerabilities with fixes, hardening score), watches it live,
emails only what needs a person (plus one digest a day), and on near-certain break-in signs saves evidence and
cuts the machine off the network while keeping your way in. Run "sudo pahara setup" after installing.

%prep
%setup -q -n pahara-%{ver}-%{_arch}

%install
install -D -m 755 bin/pahara %{buildroot}%{_bindir}/pahara
install -d %{buildroot}%{_unitdir} %{buildroot}%{_sysusersdir} %{buildroot}%{_tmpfilesdir} %{buildroot}%{_datadir}/pahara/audit
install -m 644 systemd/* %{buildroot}%{_unitdir}/
install -m 644 sysusers.d/pahara.conf %{buildroot}%{_sysusersdir}/
install -m 644 tmpfiles.d/pahara.conf %{buildroot}%{_tmpfilesdir}/
install -m 644 audit/pahara.rules %{buildroot}%{_datadir}/pahara/audit/

%pre
%sysusers_create_compat %{_sourcedir}/pahara-%{ver}-%{_arch}/sysusers.d/pahara.conf

%post
systemd-tmpfiles --create %{_tmpfilesdir}/pahara.conf || :
[ -f /etc/pahara/config.toml ] || echo "pahara installed. Next: sudo pahara setup"

%preun
if [ $1 -eq 0 ]; then
  if [ -f /etc/pahara/config.toml ] && ! %{_bindir}/pahara authorized; then
    echo "pahara: removing it needs a code sent to its alert email. Run: sudo pahara purge" >&2
    exit 1
  fi
  %{_bindir}/pahara setup --remove </dev/null || :
fi

%postun
# removed, not upgraded: settings, the mail password, state and the user go; the records stay (RPM has no purge)
if [ $1 -eq 0 ]; then
  # the record of what pahara saw (evidence, alert history, audit results) is kept in /root, root only;
  # if it can't be copied, nothing is deleted
  if [ -d /var/lib/pahara ]; then
    keep=/root/pahara-records-$(date +%%Y%%m%%d-%%H%%M%%S)
    for f in evidence watch/events.log watch/events.log.1 watch/digest.jsonl watch/queue.json unsent-report.txt last-warnings vulns.txt hardening.score last-run; do
      if [ -e "/var/lib/pahara/$f" ] || [ -L "/var/lib/pahara/$f" ]; then
        { [ -d "$keep" ] || mkdir -m 700 "$keep"; } && mkdir -p "$keep/$(dirname "$f")" \
          && cp -a --no-dereference "/var/lib/pahara/$f" "$keep/$f" || { echo "pahara: could not keep $f; nothing deleted" >&2; exit 1; }
      fi
    done
    [ -d "$keep" ] && echo "pahara: kept its records (evidence, alerts, audit results) in $keep"
  fi
  rm -rf /etc/pahara /var/lib/pahara /etc/systemd/system/pahara-audit.timer.d /run/pahara /run/pahara-responder
  if getent passwd pahara | grep -Eq '^pahara:[^:]*:([1-9][0-9]{0,2}):[^:]*:[^:]*:/nonexistent:[^:]*/(nologin|false)$'; then
    userdel pahara 2>/dev/null || :
  fi
  getent passwd pahara >/dev/null || groupdel pahara 2>/dev/null || :
  systemctl daemon-reload 2>/dev/null || :
fi

%files
%license doc/LICENSE
%doc doc/README.md doc/SECURITY.md doc/THREAT_MODEL.md doc/manual.md
%{_bindir}/pahara
%{_unitdir}/pahara-*
%{_sysusersdir}/pahara.conf
%{_tmpfilesdir}/pahara.conf
%{_datadir}/pahara
