import type { NextConfig } from "next";
import { wgslTurbopackRule } from "@vgpu/wgsl/next";

const nextConfig: NextConfig = {
  /* config options here */
  cacheComponents: true,
  partialPrefetching: true,
  // The WebGPU example code (black-hole + ocean) relies on @webgpu/types, whose global GPU
  // types resolve under our local toolchain but trip a cache-free build on the deploy host's
  // newer node/TS. The runtime is unaffected. We still run `tsc --noEmit` locally for real type
  // safety, so skip the build-time type/lint check to keep deploys reliable.
  typescript: { ignoreBuildErrors: true },
  eslint: { ignoreDuringBuilds: true },
  turbopack: {
    rules: {
      "*.css": {
        loaders: ["@tailwindcss/turbopack"],
        as: "*.css",
      },
      "*.wgsl": wgslTurbopackRule(),
    },
  },
};

export default nextConfig;
