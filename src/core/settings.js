// SPDX-License-Identifier: AGPL-3.0-or-later
// Bounds shared by local settings, managed (policy) settings, the Chrome schema and the Nix module.
// Keep these values in sync with managed-schema.json and flake.nix.

export const SETTINGS_LIMITS = Object.freeze({
  lockMinutes: Object.freeze({ min: 0, max: 1440 }),
  clipboardSeconds: Object.freeze({ min: 0, max: 3600 }),
});

export const isSafeIntegerInRange = (value, { min, max }) =>
  Number.isSafeInteger(value) && value >= min && value <= max;

export const isLockMinutes = (value) =>
  isSafeIntegerInRange(value, SETTINGS_LIMITS.lockMinutes);

export const isClipboardSeconds = (value) =>
  isSafeIntegerInRange(value, SETTINGS_LIMITS.clipboardSeconds);
