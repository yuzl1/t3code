import { useAtomValue } from "@effect/atom-react";
import { AuthAccessWriteScope } from "@t3tools/contracts/auth";
import type { EnvironmentId } from "@t3tools/contracts/baseSchemas";
import {
  normalizeRemoteAccessAddress,
  REMOTE_ACCESS_ADDRESS_MAX_LENGTH,
} from "@t3tools/contracts/settings";
import { msg, useGT, useMessages } from "gt-react";
import { useState } from "react";

import { useEnvironmentSettings, useUpdateEnvironmentSettings } from "~/hooks/useSettings";
import { serverEnvironment } from "~/state/server";
import { useEnvironmentScope } from "~/state/session";
import { Button } from "../ui/button";
import { Textarea } from "../ui/textarea";
import { SettingsRow, SettingsSection } from "./settingsLayout";
import { useSearchableSetting } from "./settingsSearch";

export function RemoteAccessSettingsSection({
  environmentId,
}: {
  readonly environmentId: EnvironmentId;
}) {
  const gt = useGT();
  const m = useMessages();
  const searchableSetting = useSearchableSetting();
  const supported = useAtomValue(
    serverEnvironment.configValueAtom(environmentId),
    (config) => config?.environment.capabilities.remoteAccessSettings === true,
  );
  const enabled = useEnvironmentSettings(environmentId, (settings) => settings.remoteAccessEnabled);
  const addresses = useEnvironmentSettings(
    environmentId,
    (settings) => settings.remoteAccessAddresses,
  );
  const canWrite = useEnvironmentScope(environmentId, AuthAccessWriteScope);
  const updateSettings = useUpdateEnvironmentSettings(environmentId);
  const normalizedAddresses = addresses.join("\n");
  const [draft, setDraft] = useState(normalizedAddresses);
  const [lastPersisted, setLastPersisted] = useState(normalizedAddresses);
  const [validationError, setValidationError] = useState<string | null>(null);

  if (lastPersisted !== normalizedAddresses) {
    setLastPersisted(normalizedAddresses);
    setDraft(normalizedAddresses);
  }

  if (!supported) return null;

  const saveAddresses = () => {
    const lines = draft
      .split(/\r?\n/u)
      .map((line) => line.trim())
      .filter((line) => line.length > 0);
    const normalized: Array<string> = [];
    for (const line of lines) {
      if (line.length > REMOTE_ACCESS_ADDRESS_MAX_LENGTH) {
        setValidationError(
          m(
            msg`Each address must be shorter than ${{ maxLength: REMOTE_ACCESS_ADDRESS_MAX_LENGTH }} characters.`,
          ),
        );
        return;
      }
      const address = normalizeRemoteAccessAddress(line);
      if (address === null) {
        setValidationError(
          gt`Enter only HTTPS origins, such as https://mac.tailnet.ts.net or https://example.com:8443.`,
        );
        return;
      }
      if (!normalized.includes(address)) normalized.push(address);
    }
    if (normalized.length > 16) {
      setValidationError(gt`Add at most 16 Remote Access addresses.`);
      return;
    }
    setValidationError(null);
    setDraft(normalized.join("\n"));
    updateSettings({ remoteAccessAddresses: normalized });
  };

  return (
    <SettingsSection {...searchableSetting("remote-access")}>
      <SettingsRow
        title={gt`Remote Access`}
        description={gt`Save HTTPS addresses that reach this machine from another network. T3 Code does not punch holes, provide a relay, or discover public addresses; connectivity depends on your own VPN, Tailscale, or port forwarding.`}
        control={
          <Button
            size="sm"
            variant={enabled ? "outline" : "default"}
            disabled={!canWrite}
            onClick={() => updateSettings({ remoteAccessEnabled: !enabled })}
          >
            {enabled ? gt`Turn off` : gt`Turn on`}
          </Button>
        }
      />
      <div className="space-y-2 px-3 pb-3 sm:px-4">
        <label htmlFor="remote-access-addresses" className="block text-xs font-medium">
          {gt`Reachable addresses`}
        </label>
        <Textarea
          id="remote-access-addresses"
          dir="ltr"
          value={draft}
          onChange={(event) => {
            setDraft(event.target.value);
            setValidationError(null);
          }}
          placeholder={"https://mac.tailnet.ts.net\nhttps://example.com:8443"}
          rows={4}
          disabled={!canWrite}
          spellCheck={false}
        />
        <p className="text-xs leading-relaxed text-muted-foreground">
          {gt`One address per line. Only HTTPS origins are accepted. Paired devices try these addresses after local routes fail.`}
        </p>
        {validationError ? <p className="text-xs text-destructive">{validationError}</p> : null}
        <Button
          size="sm"
          variant="outline"
          disabled={!canWrite || draft === normalizedAddresses}
          onClick={saveAddresses}
        >
          {gt`Save addresses`}
        </Button>
      </div>
    </SettingsSection>
  );
}
