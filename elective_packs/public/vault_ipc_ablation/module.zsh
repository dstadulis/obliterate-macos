#!/usr/bin/env zsh
# SPDX-License-Identifier: MIT
# Backwards-compatible ElectiveModule shim delegating to ablation.zsh
source "${OBLITERATE_ABLATION_DIR:-${OBLITERATE_MODULE_DIR:-${0:A:h}}}/ablation.zsh"
