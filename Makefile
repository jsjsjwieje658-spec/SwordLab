# Plain recursive wrapper, not a Theos project. Theos' SUBPROJECTS mechanism
# resolves to no-op targets when a tree mixes an application instance with
# framework instances, so each subproject is entered separately here. The CI
# packaging script (build_ipa.sh) does the same thing.
export THEOS

SUBDIRS = Exploits/DarkSword Exploits/ClearSword App

all:
	@for d in $(SUBDIRS); do $(MAKE) -C $$d all || exit 1; done

install: all
	@for d in $(SUBDIRS); do $(MAKE) -C $$d install || exit 1; done

clean:
	@for d in $(SUBDIRS); do $(MAKE) -C $$d clean || exit 1; done

.PHONY: all install clean
