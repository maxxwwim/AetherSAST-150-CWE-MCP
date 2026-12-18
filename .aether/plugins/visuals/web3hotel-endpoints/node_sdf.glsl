void aetherNodeSurface(in NodeCtx ctx, out vec3 rgb, out float alpha) {
  // Crystalline faceted beacon for Web3Hotel endpoints & architecture nodes
  float facet = 0.04 * cos(ctx.angle * 6.0 + ctx.phase);
  float rFac = ctx.r * (1.0 + facet);
  float pulse = 0.90 + 0.10 * sin(ctx.time * 2.6 + ctx.phase);

  float core = 1.0 - smoothstep(0.0, 0.34 + 0.08 * ctx.metric0, rFac);
  float innerRing = (1.0 - smoothstep(0.0, 0.075, abs(rFac - 0.52))) * 0.95;
  float outerRing = (1.0 - smoothstep(0.0, 0.055, abs(ctx.r - 0.78))) * 0.55 * pulse;
  float glow = (1.0 - smoothstep(0.24, 0.99, ctx.r)) * (0.48 + 0.26 * ctx.metric0) * pulse;

  vec3 highlight = mix(ctx.color.rgb, vec3(0.95, 0.98, 1.0), 0.72);
  rgb = ctx.color.rgb * (core * 0.92 + glow * 0.90) + highlight * (core * 0.45 + innerRing * 0.85 + outerRing * 0.55);
  alpha = clamp(core * 0.96 + innerRing * 0.92 + outerRing * 0.60 + glow * 0.52, 0.0, 1.0);
}
