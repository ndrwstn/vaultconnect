// SPDX-License-Identifier: AGPL-3.0-or-later
// Bumped whenever messages between pages and the background change shape. Pages compare it with the
// running service worker: after an update of an unpacked extension, pages load the new code from disk
// while the worker may still run the old one until the extension is reloaded.
export const API_LEVEL = 35;
