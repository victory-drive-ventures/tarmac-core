// SPDX-License-Identifier: Apache-2.0
/**
 * WebGPU probe: reads adapter limits and asks for a device with storage
 * buffers up to 1 GiB (capped at what the adapter offers). The result goes
 * into state/device-profile.json next to the OS probe's RAM and SSD figures.
 * `gpu` is injected (navigator.gpu in a browser) so the probe is testable.
 */

export const WANTED_BUFFER_BYTES = 1024 * 1024 * 1024;

export interface GpuLike {
	requestAdapter(options?: { powerPreference?: "high-performance" | "low-power" }): Promise<AdapterLike | null>;
}
export interface AdapterLike {
	readonly limits: { readonly maxBufferSize: number; readonly maxStorageBufferBindingSize: number };
	readonly info?: { readonly vendor?: string; readonly architecture?: string; readonly description?: string };
	requestDevice(descriptor?: { requiredLimits?: Record<string, number> }): Promise<{ readonly limits: AdapterLike["limits"]; destroy?(): void }>;
}

export interface WebGpuProbe {
	readonly supported: boolean;
	readonly adapter: string | null;
	readonly max_buffer_size: number;
	readonly max_storage_buffer_binding_size: number;
	/** True when the device granted a full 1 GiB storage binding. */
	readonly gigabyte_buffers: boolean;
}

export async function probeWebGpu(gpu: GpuLike | undefined | null): Promise<WebGpuProbe> {
	const none: WebGpuProbe = { supported: false, adapter: null, max_buffer_size: 0, max_storage_buffer_binding_size: 0, gigabyte_buffers: false };
	if (!gpu) return none;
	const adapter = await gpu.requestAdapter({ powerPreference: "high-performance" });
	if (!adapter) return none;
	const maxBufferSize = Math.min(adapter.limits.maxBufferSize, WANTED_BUFFER_BYTES);
	const maxStorageBufferBindingSize = Math.min(adapter.limits.maxStorageBufferBindingSize, WANTED_BUFFER_BYTES);
	const device = await adapter.requestDevice({ requiredLimits: { maxBufferSize, maxStorageBufferBindingSize } });
	device.destroy?.();
	const name = [adapter.info?.vendor, adapter.info?.architecture, adapter.info?.description].filter(Boolean).join(" ") || "unknown";
	return {
		supported: true,
		adapter: name,
		max_buffer_size: device.limits.maxBufferSize,
		max_storage_buffer_binding_size: device.limits.maxStorageBufferBindingSize,
		gigabyte_buffers: device.limits.maxStorageBufferBindingSize >= WANTED_BUFFER_BYTES,
	};
}
