"""Detection engines.

Each engine consumes observations gathered by the scanner and produces
findings. Engines never contact the target directly and never read the
target's ground truth: they reason only over what was measured.
"""