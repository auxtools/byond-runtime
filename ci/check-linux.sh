#!/bin/sh
# Fails when a built .so would not load on Debian bookworm: not 32-bit x86, a
# library outside the base system, or a glibc or libstdc++ symbol newer than
# bookworm ships.
set -eu
GLIBC=2.36
GLIBCXX=3.4.30
LIBRARIES="libc.so.6 libm.so.6 libgcc_s.so.1 libstdc++.so.6 ld-linux.so.2"

newest() {
	objdump -T "$1" | grep -o "${2}_[0-9][0-9.]*" | cut -d _ -f 2 | sort -uV | tail -n 1
}

later() {
	[ -n "$1" ] && [ "$1" != "$2" ] && [ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | tail -n 1)" = "$1" ]
}

status=0
for file; do
	readelf -h "$file" | grep -q 'Machine: *Intel 80386' || { echo "$file isn't a 32-bit x86 program"; status=1; }
	for library in $(readelf -d "$file" | sed -n 's/.*(NEEDED).*\[\(.*\)\]/\1/p'); do
		case " $LIBRARIES " in
			*" $library "*) ;;
			*) echo "$file imports unexpected library: $library"; status=1 ;;
		esac
	done
	glibc=$(newest "$file" GLIBC)
	glibcxx=$(newest "$file" GLIBCXX)
	echo "$file: glibc $glibc${glibcxx:+, libstdc++ (GLIBCXX) $glibcxx}"
	if later "$glibc" "$GLIBC"; then echo "$file needs glibc $glibc, newer than $GLIBC"; status=1; fi
	if later "$glibcxx" "$GLIBCXX"; then echo "$file needs GLIBCXX $glibcxx, newer than $GLIBCXX"; status=1; fi
done
exit $status
