import {
  DesktopDirectHttpRequestSchema,
  DesktopDirectHttpResponseSchema,
  DesktopDirectWebSocketCloseIpcInputSchema,
  DesktopDirectWebSocketIpcEventSchema,
  DesktopDirectWebSocketOpenIpcInputSchema,
  DesktopDirectWebSocketSendIpcInputSchema,
  DesktopDiscoveredDirectEnvironmentSchema,
} from "@t3tools/contracts/ipc";
import * as Effect from "effect/Effect";
import * as Schema from "effect/Schema";
import * as Electron from "electron";

import { scanDirectEnvironments as scanMacDirectEnvironments } from "../../direct/DirectBonjourScanner.ts";
import * as DirectTransportBridge from "../../direct/DirectTransportBridge.ts";
import * as IpcChannels from "../channels.ts";
import * as DesktopIpc from "../DesktopIpc.ts";

const encodeDirectWebSocketEvent = Schema.encodeSync(DesktopDirectWebSocketIpcEventSchema);

class DirectDiscoveryError extends Schema.TaggedError<DirectDiscoveryError>()(
  "DirectDiscoveryError",
  { cause: Schema.Defect() },
) {
  override get message(): string {
    return "Direct Bonjour discovery failed.";
  }
}

export const scanDirectEnvironments = DesktopIpc.makeIpcMethod({
  channel: IpcChannels.SCAN_DIRECT_ENVIRONMENTS_CHANNEL,
  payload: Schema.Void,
  result: Schema.Array(DesktopDiscoveredDirectEnvironmentSchema),
  handler: Effect.fn("desktop.ipc.directEnvironment.scan")(function* () {
    return yield* Effect.tryPromise({
      try: () => scanMacDirectEnvironments(),
      catch: (cause) => new DirectDiscoveryError({ cause }),
    }).pipe(
      Effect.catchTags({
        DirectDiscoveryError: (error) =>
          Effect.logWarning(error.message, { cause: error.cause }).pipe(Effect.as([])),
      }),
    );
  }),
});

class DirectTransportIpcError extends Schema.TaggedError<DirectTransportIpcError>()(
  "DirectTransportIpcError",
  { cause: Schema.Defect() },
) {
  override get message(): string {
    return DirectTransportBridge.publicDirectTransportMessage(this.cause);
  }
}

function directTransportOwner(event: DesktopIpc.DesktopIpcInvokeEvent | undefined, clientId = "") {
  if (event === undefined) {
    return {
      renderer: undefined,
      owner: {
        ownerWebContentsId: -1,
        clientId,
      },
    };
  }
  const renderer = Electron.webContents.fromId(event.sender.id);
  return {
    renderer: renderer == null || renderer.isDestroyed() ? undefined : renderer,
    owner: {
      ownerWebContentsId: event.sender.id,
      clientId,
    },
  };
}

export const sendDirectHttp = DesktopIpc.makeIpcMethod({
  channel: IpcChannels.SEND_DIRECT_HTTP_CHANNEL,
  payload: DesktopDirectHttpRequestSchema,
  result: DesktopDirectHttpResponseSchema,
  handler: Effect.fn("desktop.ipc.directEnvironment.sendHttp")(function* (request) {
    const bridge = yield* DirectTransportBridge.DirectTransportBridge;
    return yield* Effect.tryPromise({
      try: () => bridge.sendHttp(request),
      catch: (cause) => new DirectTransportIpcError({ cause }),
    });
  }),
});

export const openDirectWebSocket = DesktopIpc.makeIpcMethod({
  channel: IpcChannels.OPEN_DIRECT_WEB_SOCKET_CHANNEL,
  payload: DesktopDirectWebSocketOpenIpcInputSchema,
  result: Schema.String,
  handler: Effect.fn("desktop.ipc.directEnvironment.openWebSocket")(function* (input, event) {
    const { renderer, owner } = directTransportOwner(event);
    if (renderer === undefined) {
      return yield* new DirectTransportIpcError({
        cause: new DirectTransportBridge.DirectTransportError("connection-not-found"),
      });
    }
    const bridge = yield* DirectTransportBridge.DirectTransportBridge;
    return yield* Effect.try({
      try: () =>
        bridge.openWebSocket({ ...owner, clientId: input.clientId }, input, (socketEvent) => {
          if (renderer.isDestroyed()) return;
          const encoded = encodeDirectWebSocketEvent(socketEvent);
          renderer.send(IpcChannels.DIRECT_WEB_SOCKET_EVENT_CHANNEL, encoded);
        }),
      catch: (cause) => new DirectTransportIpcError({ cause }),
    });
  }),
});

export const sendDirectWebSocket = DesktopIpc.makeIpcMethod({
  channel: IpcChannels.SEND_DIRECT_WEB_SOCKET_CHANNEL,
  payload: DesktopDirectWebSocketSendIpcInputSchema,
  result: Schema.Void,
  handler: Effect.fn("desktop.ipc.directEnvironment.sendWebSocket")(function* (input, event) {
    const { owner } = directTransportOwner(event, input.clientId);
    const bridge = yield* DirectTransportBridge.DirectTransportBridge;
    yield* Effect.try({
      try: () => bridge.sendWebSocket(owner, input),
      catch: (cause) => new DirectTransportIpcError({ cause }),
    });
  }),
});

export const closeDirectWebSocket = DesktopIpc.makeIpcMethod({
  channel: IpcChannels.CLOSE_DIRECT_WEB_SOCKET_CHANNEL,
  payload: DesktopDirectWebSocketCloseIpcInputSchema,
  result: Schema.Void,
  handler: Effect.fn("desktop.ipc.directEnvironment.closeWebSocket")(function* (input, event) {
    const { owner } = directTransportOwner(event, input.clientId);
    const bridge = yield* DirectTransportBridge.DirectTransportBridge;
    yield* Effect.try({
      try: () => bridge.closeWebSocket(owner, input),
      catch: (cause) => new DirectTransportIpcError({ cause }),
    });
  }),
});
