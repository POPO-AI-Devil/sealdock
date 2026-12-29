#!/usr/bin/env node
import { CORE_VERSION } from "@sealdock/core";
import { PROXY_PACKAGE_VERSION } from "@sealdock/proxy";

export const CLI_VERSION = "0.1.0";

export function getCliBanner(): string {
  return `sealdock/${CLI_VERSION} (core ${CORE_VERSION}, proxy ${PROXY_PACKAGE_VERSION})`;
}
