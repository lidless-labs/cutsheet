import assert from "node:assert/strict";
import { test } from "node:test";
import { withUnmanagedConfig } from "./deviceConfig.ts";

test("keeps stored fields the edit form has no input for", () => {
  const stored = { url: "https://controller.example", username: "viewer", password: "***", unifi_os: true };
  const edited = { url: "https://controller.example", username: "viewer", password: "***" };
  assert.deepEqual(withUnmanagedConfig("unifi", "unifi", stored, edited), { ...edited, unifi_os: true });
});

test("keeps eero base_url and unknown fields", () => {
  const stored = { session_token: "***", network_id: "net-1", base_url: "https://api.example.invalid", label: "keep" };
  const edited = { session_token: "***", network_id: "net-1" };
  assert.deepEqual(withUnmanagedConfig("eero", "eero", stored, edited), {
    ...edited,
    base_url: "https://api.example.invalid",
    label: "keep",
  });
});

test("a cleared form field stays cleared", () => {
  const stored = { host: "192.0.2.10", username: "operator", command: "show running-config" };
  const edited = { host: "192.0.2.10", username: "operator" };
  assert.deepEqual(withUnmanagedConfig("ssh", "ssh", stored, edited), edited);
});

test("a collector type change starts from the edited config only", () => {
  const stored = { path: "/srv/configs/gw1.cfg", extra: "x" };
  const edited = { host: "192.0.2.10", username: "operator" };
  assert.deepEqual(withUnmanagedConfig("file", "ssh", stored, edited), edited);
});
