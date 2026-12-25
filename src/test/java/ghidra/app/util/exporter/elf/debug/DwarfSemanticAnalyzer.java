/*
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 * 
 *      http://www.apache.org/licenses/LICENSE-2.0
 * 
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package ghidra.app.util.exporter.elf.debug;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.stream.Collectors;

import net.boricj.bft.dwarf.DwarfFile;
import net.boricj.bft.dwarf.constants.DwarfAttributeName;
import net.boricj.bft.dwarf.constants.DwarfTag;
import net.boricj.bft.dwarf.model.DwarfCompilationUnit;
import net.boricj.bft.dwarf.model.DwarfDie;
import net.boricj.bft.dwarf.model.DwarfDieAttribute;
import net.boricj.bft.dwarf.model.DwarfStringReferenceValue;
import net.boricj.bft.dwarf.model.DwarfStringValue;

/**
 * Semantic analyzer for DWARF debug information.
 * 
 * Extracts and summarizes type information, globals, functions, and their signatures
 * to enable comparison between generated and reference DWARF for semantic equivalence
 * (independent of byte offsets, DIE ordering, or internal representation details).
 */
public class DwarfSemanticAnalyzer {
	private final DwarfFile dwarfFile;
	private final Map<String, DIESummary> globalsByName = new TreeMap<>();
	private final Map<String, DIESummary> functionsByName = new TreeMap<>();
	private final Map<String, DIESummary> typesByName = new TreeMap<>();
	private final List<String> diagnostics = new ArrayList<>();

	/**
	 * Summary of a DIE and its semantic traits (independent of byte offsets).
	 */
	public record DIESummary(
			String name,
			DwarfTag tag,
			boolean hasTypeAttribute,
			String typeReferenceName,
			List<String> attributeNames,
			List<DIESummary> children,
			Map<String, String> attributeValues) {
		@Override
		public String toString() {
			StringBuilder sb = new StringBuilder();
			String tagName = tag != null ? tag.name() : "unknown";
			sb.append(String.format("DIE(tag=%s, name=%s", tagName, name));
			if (hasTypeAttribute) {
				sb.append(String.format(", type=%s",
					typeReferenceName != null ? typeReferenceName : "<ref>"));
			}
			if (!attributeNames.isEmpty()) {
				sb.append(", attrs=[").append(String.join(", ", attributeNames)).append("]");
			}
			if (!children.isEmpty()) {
				sb.append(String.format(", children=%d", children.size()));
			}
			sb.append(")");
			return sb.toString();
		}
	}

	public DwarfSemanticAnalyzer(DwarfFile dwarfFile) {
		this.dwarfFile = dwarfFile;
		analyze();
	}

	private void analyze() {
		if (dwarfFile == null || dwarfFile.getDebugInfo() == null) {
			diagnostics.add("No debug info available");
			return;
		}

		try {
			for (DwarfCompilationUnit cu : dwarfFile.getDebugInfo().getCompilationUnits()) {
				if (cu == null || cu.getDies() == null || cu.getDies().isEmpty()) {
					continue;
				}
				// Root DIE is typically the first DIE in the CU
				DwarfDie rootDie = cu.getDies().get(0);
				analyzeDie(rootDie, cu);
			}
		}
		catch (Exception e) {
			diagnostics.add(String.format("Error analyzing DWARF: %s", e.getMessage()));
		}
	}

	private void analyzeDie(DwarfDie die, DwarfCompilationUnit cu) {
		if (die == null) {
			return;
		}

		DwarfTag tag = die.getTag();
		if (tag == null) {
			return;
		}

		String dieName = extractName(die);
		DIESummary summary = summarizeDie(die, cu);

		if (tag == DwarfTag.DW_TAG_variable) {
			globalsByName.put(dieName, summary);
		}
		else if (tag == DwarfTag.DW_TAG_subprogram) {
			functionsByName.put(dieName, summary);
		}
		else if (isTypeTag(tag)) {
			typesByName.put(dieName, summary);
		}

		// Recursively analyze children
		if (die.getChildren() != null) {
			for (DwarfDie child : die.getChildren()) {
				analyzeDie(child, cu);
			}
		}
	}

	private boolean isTypeTag(DwarfTag tag) {
		if (tag == null) {
			return false;
		}
		return tag == DwarfTag.DW_TAG_base_type ||
			tag == DwarfTag.DW_TAG_pointer_type ||
			tag == DwarfTag.DW_TAG_const_type ||
			tag == DwarfTag.DW_TAG_array_type ||
			tag == DwarfTag.DW_TAG_structure_type ||
			tag == DwarfTag.DW_TAG_union_type ||
			tag == DwarfTag.DW_TAG_subroutine_type;
	}

	private String extractName(DwarfDie die) {
		if (die == null || die.getAttributes() == null) {
			return "<unnamed>";
		}
		for (DwarfDieAttribute attr : die.getAttributes()) {
			if (attr != null && attr.attributeName() == DwarfAttributeName.DW_AT_name) {
				Object value = attr.value();
				if (value instanceof DwarfStringReferenceValue stringReferenceValue) {
					return stringReferenceValue.value();
				}
				if (value instanceof DwarfStringValue stringValue) {
					return stringValue.value();
				}
				if (value != null) {
					return value.toString();
				}
			}
		}
		return "<unnamed>";
	}

	private DIESummary summarizeDie(DwarfDie die, DwarfCompilationUnit cu) {
		String name = extractName(die);
		DwarfTag tag = die.getTag();
		boolean hasTypeAttribute = false;
		String typeReferenceName = null;

		List<String> attributeNames = new ArrayList<>();
		Map<String, String> attributeValues = new HashMap<>();

		if (die.getAttributes() != null) {
			for (DwarfDieAttribute attr : die.getAttributes()) {
				if (attr == null) {
					continue;
				}
				DwarfAttributeName attrName = attr.attributeName();
				if (attrName != null) {
					attributeNames.add(attrName.name());
					if (attrName == DwarfAttributeName.DW_AT_type) {
						hasTypeAttribute = true;
						Object value = attr.value();
						if (value != null) {
							typeReferenceName = String.valueOf(value);
						}
					}
					if (attr.value() != null) {
						attributeValues.put(attrName.name(), String.valueOf(attr.value()));
					}
				}
			}
		}

		// Recursively summarize children
		List<DIESummary> childSummaries = new ArrayList<>();
		if (die.getChildren() != null) {
			for (DwarfDie child : die.getChildren()) {
				if (child != null) {
					childSummaries.add(summarizeDie(child, cu));
				}
			}
		}

		return new DIESummary(
			name,
			tag,
			hasTypeAttribute,
			typeReferenceName,
			attributeNames,
			childSummaries,
			attributeValues);
	}

	/**
	 * Get semantic summary of globals (top-level variables).
	 */
	public Map<String, DIESummary> getGlobals() {
		return new TreeMap<>(globalsByName);
	}

	/**
	 * Get semantic summary of functions (subprograms).
	 */
	public Map<String, DIESummary> getFunctions() {
		return new TreeMap<>(functionsByName);
	}

	/**
	 * Get semantic summary of type definitions.
	 */
	public Map<String, DIESummary> getTypes() {
		return new TreeMap<>(typesByName);
	}

	/**
	 * Produces a diagnostic report comparing structural and semantic traits.
	 */
	public String diagnosticReport() {
		StringBuilder sb = new StringBuilder();
		sb.append("=== DWARF Semantic Analysis ===\n");

		sb.append(String.format("Globals: %d\n", globalsByName.size()));
		for (var entry : globalsByName.entrySet()) {
			DIESummary summary = entry.getValue();
			sb.append(String.format("  - %s: %s\n", entry.getKey(),
				summary.hasTypeAttribute ? "HAS type" : "NO type"));
			if (!summary.attributeNames.isEmpty()) {
				sb.append(String.format("      attributes: %s\n",
					String.join(", ", summary.attributeNames)));
			}
		}

		sb.append(String.format("\nFunctions: %d\n", functionsByName.size()));
		for (var entry : functionsByName.entrySet()) {
			DIESummary summary = entry.getValue();
			int paramCount = (int) summary.children.stream()
					.filter(c -> c.tag == DwarfTag.DW_TAG_formal_parameter)
					.count();
			sb.append(String.format("  - %s: %s, parameters=%d\n", entry.getKey(),
				summary.hasTypeAttribute ? "HAS return type" : "NO return type", paramCount));

			// Check parameter types
			int paramTyped = (int) summary.children.stream()
					.filter(c -> c.tag == DwarfTag.DW_TAG_formal_parameter && c.hasTypeAttribute)
					.count();
			if (paramCount > 0 && paramTyped < paramCount) {
				sb.append(
					String.format("      WARNING: only %d/%d parameters have types\n", paramTyped,
						paramCount));
			}
		}

		sb.append(String.format("\nTypes: %d\n", typesByName.size()));
		for (var entry : typesByName.entrySet()) {
			DIESummary summary = entry.getValue();
			String tagName = summary.tag != null ? summary.tag.name() : "unknown";
			sb.append(String.format("  - %s: %s\n", entry.getKey(), tagName));
		}

		if (!diagnostics.isEmpty()) {
			sb.append("\nDiagnostics:\n");
			for (String diag : diagnostics) {
				sb.append(String.format("  - %s\n", diag));
			}
		}

		return sb.toString();
	}

	/**
	 * Compares two semantic analyses and returns a gap report.
	 */
	public static String compareSemantics(DwarfSemanticAnalyzer reference,
			DwarfSemanticAnalyzer generated) {
		StringBuilder sb = new StringBuilder();
		sb.append("=== DWARF Semantic Comparison ===\n");

		// Compare globals
		sb.append("--- Globals ---\n");
		Map<String, DIESummary> refGlobals = reference.getGlobals();
		Map<String, DIESummary> genGlobals = generated.getGlobals();
		for (String name : refGlobals.keySet()) {
			DIESummary refSummary = refGlobals.get(name);
			DIESummary genSummary = genGlobals.get(name);
			if (genSummary == null) {
				sb.append(String.format("MISSING: %s\n", name));
			}
			else {
				if (refSummary.hasTypeAttribute && !genSummary.hasTypeAttribute) {
					sb.append(String.format("GAP: %s has type in reference but NOT in generated\n",
						name));
				}
			}
		}

		// Compare functions
		sb.append("--- Functions ---\n");
		Map<String, DIESummary> refFunctions = reference.getFunctions();
		Map<String, DIESummary> genFunctions = generated.getFunctions();
		for (String name : refFunctions.keySet()) {
			DIESummary refSummary = refFunctions.get(name);
			DIESummary genSummary = genFunctions.get(name);
			if (genSummary == null) {
				sb.append(String.format("MISSING: %s\n", name));
			}
			else {
				// Check return type
				if (refSummary.hasTypeAttribute && !genSummary.hasTypeAttribute) {
					sb.append(
						String.format("GAP: %s has return type in reference but NOT in generated\n",
							name));
				}

				// Check parameter types
				List<DIESummary> refParams = refSummary.children.stream()
						.filter(c -> c.tag == DwarfTag.DW_TAG_formal_parameter)
						.collect(Collectors.toList());
				List<DIESummary> genParams = genSummary.children.stream()
						.filter(c -> c.tag == DwarfTag.DW_TAG_formal_parameter)
						.collect(Collectors.toList());

				for (int i = 0; i < Math.min(refParams.size(), genParams.size()); i++) {
					DIESummary refParam = refParams.get(i);
					DIESummary genParam = genParams.get(i);
					if (refParam.hasTypeAttribute && !genParam.hasTypeAttribute) {
						sb.append(String.format(
							"GAP: %s parameter %d (%s) has type in reference but NOT in generated\n",
							name, i, refParam.name));
					}
				}

				if (refParams.size() != genParams.size()) {
					sb.append(String.format("GAP: %s parameter count mismatch: ref=%d, gen=%d\n",
						name, refParams.size(), genParams.size()));
				}
			}
		}

		// Compare types
		sb.append("--- Types ---\n");
		Map<String, DIESummary> refTypes = reference.getTypes();
		Map<String, DIESummary> genTypes = generated.getTypes();
		long refTypeCount = refTypes.values()
				.stream()
				.filter(t -> t.tag != null)
				.count();
		long genTypeCount = genTypes.values()
				.stream()
				.filter(t -> t.tag != null)
				.count();
		sb.append(String.format("Type DIEs: ref=%d, gen=%d\n", refTypeCount, genTypeCount));
		if (refTypeCount > genTypeCount) {
			sb.append(String.format("GAP: generated DWARF is missing %d type DIEs\n",
				refTypeCount - genTypeCount));
		}

		return sb.toString();
	}
}
