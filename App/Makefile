# Theos build of the test app itself. Mirrors the SwordLab target in
# project.yml: ARC on, UIKit app, iOS 15.0 deployment. The two exploit modules
# are dlopen()ed at runtime, so they are embedded as resources rather than
# linked here; build_ipa.sh stages them into SwordLab.app/Frameworks.
# Cross-compile for iOS with the Theos Linux toolchain. The last field is the
# minimum OS version, matching IPHONEOS_DEPLOYMENT_TARGET in project.yml.
TARGET = iphone:clang:latest:15.0
# The Theos Linux toolchain is LLVM 11, which predates the final arm64e ABI and
# warns when it links arm64e objects. A plain arm64 slice loads fine on every
# A11-A18 device and is what this harness needs. Theos reads the per-instance
# ARCHS variable, not THEOS_ARCH.

include $(THEOS)/makefiles/common.mk

APPLICATION_NAME = SwordLab
SwordLab_ARCHS = arm64

SwordLab_FILES = main.m AppDelegate.m ViewController.m
SwordLab_CFLAGS = -I../Support -I../Support/include -fobjc-arc \
	-Wno-deprecated-declarations
SwordLab_FRAMEWORKS = UIKit Foundation CoreFoundation
SwordLab_INSTALL_PATH = /Applications

include $(THEOS_MAKE_PATH)/application.mk
