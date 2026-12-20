# burritoSec - Main Makefile
# Auto-detects platform and dispatches to platform-specific Makefile

UNAME_S := $(shell uname -s)

ifeq ($(OS),Windows_NT)
    PLATFORM := windows
else ifeq ($(UNAME_S),Darwin)
    PLATFORM := mac
else ifeq ($(UNAME_S),Linux)
    PLATFORM := linux
else
    $(error Unsupported platform: $(UNAME_S))
endif

# Clean GitHub export into a separate folder (never copies .git or local evidence)
GITHUB_DIR ?= ../burritoSec-github

.PHONY: github-export

github-export:
	@set -e; \
	VERSION=$$(python3 scripts/version.py current); \
	ZIP_DIR=$$(mktemp -d); \
	trap 'rm -rf "$$ZIP_DIR"' EXIT; \
	python3 scripts/export-source.py --rev HEAD --output-dir "$$ZIP_DIR"; \
	if [ -e "$(GITHUB_DIR)" ] && [ "$$(ls -A "$(GITHUB_DIR)" 2>/dev/null)" ]; then \
		echo "Refusing to overwrite non-empty directory: $(GITHUB_DIR)" >&2; exit 1; \
	fi; \
	mkdir -p "$(GITHUB_DIR)"; \
	unzip -q "$$ZIP_DIR/burritoSec-$$VERSION-source.zip" -d "$(GITHUB_DIR)"; \
	cp "$$ZIP_DIR/burritoSec-$$VERSION-source.zip" "$$ZIP_DIR/burritoSec-$$VERSION-source.zip.sha256" "$(GITHUB_DIR)/"; \
	echo "Clean source staged at: $(GITHUB_DIR)/burritoSec-$$VERSION"; \
	echo "Run: cd $(GITHUB_DIR)/burritoSec-$$VERSION && gitleaks dir . --redact"; \
	echo "Then: git init -b main && git add . && git commit -m 'Initial burritoSec source import'"

# Forward all other targets to platform-specific Makefile
%:
	$(MAKE) -f Makefile.$(PLATFORM) $@
