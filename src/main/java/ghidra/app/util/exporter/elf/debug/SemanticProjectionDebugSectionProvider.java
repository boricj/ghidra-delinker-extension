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

import java.io.IOException;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import ghidra.app.util.SymbolPreference;
import ghidra.app.util.exporter.elf.debug.model.CompositeKind;
import ghidra.app.util.exporter.elf.debug.model.ProjectedArrayType;
import ghidra.app.util.exporter.elf.debug.model.ProjectedBaseType;
import ghidra.app.util.exporter.elf.debug.model.ProjectedConstType;
import ghidra.app.util.exporter.elf.debug.model.ProjectedFunction;
import ghidra.app.util.exporter.elf.debug.model.ProjectedFunctionType;
import ghidra.app.util.exporter.elf.debug.model.ProjectedGlobal;
import ghidra.app.util.exporter.elf.debug.model.ProjectedModule;
import ghidra.app.util.exporter.elf.debug.model.ProjectedOpaqueType;
import ghidra.app.util.exporter.elf.debug.model.ProjectedParameter;
import ghidra.app.util.exporter.elf.debug.model.ProjectedPointerType;
import ghidra.app.util.exporter.elf.debug.model.ProjectedStructField;
import ghidra.app.util.exporter.elf.debug.model.ProjectedStructType;
import ghidra.app.util.exporter.elf.debug.model.ProjectedType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.lang.Endian;
import ghidra.program.model.listing.Program;
import ghidra.util.classfinder.ExtensionPoint;
import ghidra.util.task.TaskMonitor;
import net.boricj.bft.dwarf.DwarfDebugInfo;
import net.boricj.bft.dwarf.DwarfStringTable;
import net.boricj.bft.dwarf.constants.DwarfAttributeName;
import net.boricj.bft.dwarf.constants.DwarfForm;
import net.boricj.bft.dwarf.constants.DwarfLanguage;
import net.boricj.bft.dwarf.constants.DwarfTag;
import net.boricj.bft.dwarf.constants.DwarfVersion;
import net.boricj.bft.dwarf.model.DwarfAbbreviationAttribute;
import net.boricj.bft.dwarf.model.DwarfAbbreviationDeclaration;
import net.boricj.bft.dwarf.model.DwarfAbbreviationTable;
import net.boricj.bft.dwarf.model.DwarfAddressValue;
import net.boricj.bft.dwarf.model.DwarfCompilationUnit;
import net.boricj.bft.dwarf.model.DwarfCompilationUnitHeader;
import net.boricj.bft.dwarf.model.DwarfDie;
import net.boricj.bft.dwarf.model.DwarfDieAttribute;
import net.boricj.bft.dwarf.model.DwarfFlagValue;
import net.boricj.bft.dwarf.model.DwarfReferenceValue;
import net.boricj.bft.dwarf.model.DwarfStringReferenceValue;
import net.boricj.bft.dwarf.model.DwarfStringValue;
import net.boricj.bft.dwarf.model.DwarfUnsignedValue;
import net.boricj.bft.dwarf.model.DwarfValue;
import net.boricj.bft.elf.ElfFile;
import net.boricj.bft.elf.ElfSectionFlags;
import net.boricj.bft.elf.sections.ElfProgBits;

/**
 * Initial provider that performs semantic projection and records diagnostics.
 */
public class SemanticProjectionDebugSectionProvider
		implements ElfDebugSectionProvider, ExtensionPoint {
	private static final long ABBREV_CODE_COMPILE_UNIT = 1;
	private static final long ABBREV_CODE_BASE_TYPE = 2;
	private static final long ABBREV_CODE_POINTER_TYPE = 3;
	private static final long ABBREV_CODE_CONST_TYPE = 4;
	private static final long ABBREV_CODE_ARRAY_TYPE = 11;
	private static final long ABBREV_CODE_VARIABLE_TYPED = 5;
	private static final long ABBREV_CODE_VARIABLE_UNTYPED = 6;
	private static final long ABBREV_CODE_SUBPROGRAM_TYPED = 7;
	private static final long ABBREV_CODE_SUBPROGRAM_UNTYPED = 8;
	private static final long ABBREV_CODE_FORMAL_PARAMETER_TYPED = 9;
	private static final long ABBREV_CODE_FORMAL_PARAMETER_UNTYPED = 10;
	private static final long ABBREV_CODE_STRUCTURE_TYPE = 12;
	private static final long ABBREV_CODE_UNION_TYPE = 13;
	private static final long ABBREV_CODE_MEMBER_TYPED = 14;
	private static final long ABBREV_CODE_MEMBER_UNTYPED = 15;
	private static final long ABBREV_CODE_SUBROUTINE_TYPE_TYPED = 16;
	private static final long ABBREV_CODE_SUBROUTINE_TYPE_VOID = 17;
	private static final long ABBREV_CODE_SUBROUTINE_FORMAL_PARAMETER = 18;
	private static final long ABBREV_CODE_SUBRANGE_TYPE = 19;
	private static final long ABBREV_CODE_SUBPROGRAM_TYPED_DEFINITION = 20;
	private static final long ABBREV_CODE_SUBPROGRAM_UNTYPED_DEFINITION = 21;
	private static final long ABBREV_CODE_STRUCTURE_DECLARATION = 22;
	private static final long ABBREV_CODE_UNION_DECLARATION = 23;

	@Override
	public void addDebugSections(ElfFile elf, Program program, AddressSetView fileSet,
			SymbolPreference symbolNamePreference, TaskMonitor taskMonitor, MessageLog log)
			throws IOException {
		ProjectedModule module =
			new ElfDebugProjectionBuilder().project(program, fileSet, symbolNamePreference);
		ByteOrder byteOrder =
			program.getLanguage().getLanguageDescription().getEndian() == Endian.BIG
					? ByteOrder.BIG_ENDIAN
					: ByteOrder.LITTLE_ENDIAN;

		DwarfAbbreviationTable abbreviationTable = createAbbreviationTable();
		DwarfDebugInfo debugInfo = createDebugInfo(byteOrder, program, module);
		DwarfStringTable debugStrings = debugInfo.getDebugStrings();

		elf.getSections()
				.add(new ElfProgBits(elf, ".debug_abbrev", new ElfSectionFlags(), 1,
					abbreviationTable.toByteArray()));
		elf.getSections()
				.add(new ElfProgBits(elf, ".debug_info", new ElfSectionFlags(), 1,
					debugInfo.toByteArray()));
		elf.getSections()
				.add(new ElfProgBits(elf, ".debug_str", new ElfSectionFlags(), 1,
					debugStrings.toByteArray()));

		log.appendMsg(String.format(
			"Debug projection emitted %d global DIE(s), %d function DIE(s), %d diagnostic(s).",
			module.globals().size(), module.functions().size(), module.diagnostics().size()));

		for (var diagnostic : module.diagnostics()) {
			log.appendMsg(String.format("[debug projection] %s: %s", diagnostic.code(),
				diagnostic.message()));
		}
	}

	private static DwarfAbbreviationTable createAbbreviationTable() {
		Map<Long, DwarfAbbreviationDeclaration> declarations = new LinkedHashMap<>();
		declarations.put(ABBREV_CODE_COMPILE_UNIT,
			new DwarfAbbreviationDeclaration(
				ABBREV_CODE_COMPILE_UNIT,
				DwarfTag.DW_TAG_compile_unit.getValue(),
				DwarfTag.DW_TAG_compile_unit,
				true,
				List.of(
					new DwarfAbbreviationAttribute(
						DwarfAttributeName.DW_AT_producer.getValue(),
						DwarfAttributeName.DW_AT_producer,
						DwarfForm.DW_FORM_strp,
						null),
					new DwarfAbbreviationAttribute(
						DwarfAttributeName.DW_AT_language.getValue(),
						DwarfAttributeName.DW_AT_language,
						DwarfForm.DW_FORM_data2,
						null),
					new DwarfAbbreviationAttribute(
						DwarfAttributeName.DW_AT_name.getValue(),
						DwarfAttributeName.DW_AT_name,
						DwarfForm.DW_FORM_strp,
						null),
					new DwarfAbbreviationAttribute(
						DwarfAttributeName.DW_AT_comp_dir.getValue(),
						DwarfAttributeName.DW_AT_comp_dir,
						DwarfForm.DW_FORM_strp,
						null))));

		declarations.put(ABBREV_CODE_BASE_TYPE,
			new DwarfAbbreviationDeclaration(
				ABBREV_CODE_BASE_TYPE,
				DwarfTag.DW_TAG_base_type.getValue(),
				DwarfTag.DW_TAG_base_type,
				false,
				List.of(
					new DwarfAbbreviationAttribute(
						DwarfAttributeName.DW_AT_name.getValue(),
						DwarfAttributeName.DW_AT_name,
						DwarfForm.DW_FORM_strp,
						null),
					new DwarfAbbreviationAttribute(
						DwarfAttributeName.DW_AT_byte_size.getValue(),
						DwarfAttributeName.DW_AT_byte_size,
						DwarfForm.DW_FORM_data1,
						null),
					new DwarfAbbreviationAttribute(
						DwarfAttributeName.DW_AT_encoding.getValue(),
						DwarfAttributeName.DW_AT_encoding,
						DwarfForm.DW_FORM_data1,
						null))));

		declarations.put(ABBREV_CODE_POINTER_TYPE,
			new DwarfAbbreviationDeclaration(
				ABBREV_CODE_POINTER_TYPE,
				DwarfTag.DW_TAG_pointer_type.getValue(),
				DwarfTag.DW_TAG_pointer_type,
				false,
				List.of(
					new DwarfAbbreviationAttribute(
						DwarfAttributeName.DW_AT_byte_size.getValue(),
						DwarfAttributeName.DW_AT_byte_size,
						DwarfForm.DW_FORM_data1,
						null),
					new DwarfAbbreviationAttribute(
						DwarfAttributeName.DW_AT_type.getValue(),
						DwarfAttributeName.DW_AT_type,
						DwarfForm.DW_FORM_ref4,
						null))));

		declarations.put(ABBREV_CODE_CONST_TYPE,
			new DwarfAbbreviationDeclaration(
				ABBREV_CODE_CONST_TYPE,
				DwarfTag.DW_TAG_const_type.getValue(),
				DwarfTag.DW_TAG_const_type,
				false,
				List.of(new DwarfAbbreviationAttribute(
					DwarfAttributeName.DW_AT_type.getValue(),
					DwarfAttributeName.DW_AT_type,
					DwarfForm.DW_FORM_ref4,
					null))));

		declarations.put(ABBREV_CODE_ARRAY_TYPE,
			new DwarfAbbreviationDeclaration(
				ABBREV_CODE_ARRAY_TYPE,
				DwarfTag.DW_TAG_array_type.getValue(),
				DwarfTag.DW_TAG_array_type,
				true,
				List.of(
					new DwarfAbbreviationAttribute(
						DwarfAttributeName.DW_AT_type.getValue(),
						DwarfAttributeName.DW_AT_type,
						DwarfForm.DW_FORM_ref4,
						null))));

		declarations.put(ABBREV_CODE_SUBRANGE_TYPE,
			new DwarfAbbreviationDeclaration(
				ABBREV_CODE_SUBRANGE_TYPE,
				DwarfTag.DW_TAG_subrange_type.getValue(),
				DwarfTag.DW_TAG_subrange_type,
				false,
				List.of(
					new DwarfAbbreviationAttribute(
						DwarfAttributeName.DW_AT_lower_bound.getValue(),
						DwarfAttributeName.DW_AT_lower_bound,
						DwarfForm.DW_FORM_data4,
						null),
					new DwarfAbbreviationAttribute(
						DwarfAttributeName.DW_AT_upper_bound.getValue(),
						DwarfAttributeName.DW_AT_upper_bound,
						DwarfForm.DW_FORM_data4,
						null))));

		declarations.put(ABBREV_CODE_VARIABLE_TYPED,
			new DwarfAbbreviationDeclaration(
				ABBREV_CODE_VARIABLE_TYPED,
				DwarfTag.DW_TAG_variable.getValue(),
				DwarfTag.DW_TAG_variable,
				false,
				List.of(
					new DwarfAbbreviationAttribute(
						DwarfAttributeName.DW_AT_name.getValue(),
						DwarfAttributeName.DW_AT_name,
						DwarfForm.DW_FORM_strp,
						null),
					new DwarfAbbreviationAttribute(
						DwarfAttributeName.DW_AT_external.getValue(),
						DwarfAttributeName.DW_AT_external,
						DwarfForm.DW_FORM_flag_present,
						null),
					new DwarfAbbreviationAttribute(
						DwarfAttributeName.DW_AT_type.getValue(),
						DwarfAttributeName.DW_AT_type,
						DwarfForm.DW_FORM_ref4,
						null))));

		declarations.put(ABBREV_CODE_VARIABLE_UNTYPED,
			new DwarfAbbreviationDeclaration(
				ABBREV_CODE_VARIABLE_UNTYPED,
				DwarfTag.DW_TAG_variable.getValue(),
				DwarfTag.DW_TAG_variable,
				false,
				List.of(
					new DwarfAbbreviationAttribute(
						DwarfAttributeName.DW_AT_name.getValue(),
						DwarfAttributeName.DW_AT_name,
						DwarfForm.DW_FORM_strp,
						null),
					new DwarfAbbreviationAttribute(
						DwarfAttributeName.DW_AT_external.getValue(),
						DwarfAttributeName.DW_AT_external,
						DwarfForm.DW_FORM_flag_present,
						null))));

		declarations.put(ABBREV_CODE_SUBPROGRAM_TYPED,
			new DwarfAbbreviationDeclaration(
				ABBREV_CODE_SUBPROGRAM_TYPED,
				DwarfTag.DW_TAG_subprogram.getValue(),
				DwarfTag.DW_TAG_subprogram,
				true,
				List.of(
					new DwarfAbbreviationAttribute(
						DwarfAttributeName.DW_AT_name.getValue(),
						DwarfAttributeName.DW_AT_name,
						DwarfForm.DW_FORM_strp,
						null),
					new DwarfAbbreviationAttribute(
						DwarfAttributeName.DW_AT_external.getValue(),
						DwarfAttributeName.DW_AT_external,
						DwarfForm.DW_FORM_flag_present,
						null),
					new DwarfAbbreviationAttribute(
						DwarfAttributeName.DW_AT_prototyped.getValue(),
						DwarfAttributeName.DW_AT_prototyped,
						DwarfForm.DW_FORM_flag_present,
						null),
					new DwarfAbbreviationAttribute(
						DwarfAttributeName.DW_AT_declaration.getValue(),
						DwarfAttributeName.DW_AT_declaration,
						DwarfForm.DW_FORM_flag_present,
						null),
					new DwarfAbbreviationAttribute(
						DwarfAttributeName.DW_AT_type.getValue(),
						DwarfAttributeName.DW_AT_type,
						DwarfForm.DW_FORM_ref4,
						null))));

		declarations.put(ABBREV_CODE_SUBPROGRAM_UNTYPED,
			new DwarfAbbreviationDeclaration(
				ABBREV_CODE_SUBPROGRAM_UNTYPED,
				DwarfTag.DW_TAG_subprogram.getValue(),
				DwarfTag.DW_TAG_subprogram,
				true,
				List.of(
					new DwarfAbbreviationAttribute(
						DwarfAttributeName.DW_AT_name.getValue(),
						DwarfAttributeName.DW_AT_name,
						DwarfForm.DW_FORM_strp,
						null),
					new DwarfAbbreviationAttribute(
						DwarfAttributeName.DW_AT_external.getValue(),
						DwarfAttributeName.DW_AT_external,
						DwarfForm.DW_FORM_flag_present,
						null),
					new DwarfAbbreviationAttribute(
						DwarfAttributeName.DW_AT_prototyped.getValue(),
						DwarfAttributeName.DW_AT_prototyped,
						DwarfForm.DW_FORM_flag_present,
						null),
					new DwarfAbbreviationAttribute(
						DwarfAttributeName.DW_AT_declaration.getValue(),
						DwarfAttributeName.DW_AT_declaration,
						DwarfForm.DW_FORM_flag_present,
						null))));

		declarations.put(ABBREV_CODE_SUBPROGRAM_TYPED_DEFINITION,
			new DwarfAbbreviationDeclaration(
				ABBREV_CODE_SUBPROGRAM_TYPED_DEFINITION,
				DwarfTag.DW_TAG_subprogram.getValue(),
				DwarfTag.DW_TAG_subprogram,
				true,
				List.of(
					new DwarfAbbreviationAttribute(
						DwarfAttributeName.DW_AT_name.getValue(),
						DwarfAttributeName.DW_AT_name,
						DwarfForm.DW_FORM_strp,
						null),
					new DwarfAbbreviationAttribute(
						DwarfAttributeName.DW_AT_external.getValue(),
						DwarfAttributeName.DW_AT_external,
						DwarfForm.DW_FORM_flag_present,
						null),
					new DwarfAbbreviationAttribute(
						DwarfAttributeName.DW_AT_prototyped.getValue(),
						DwarfAttributeName.DW_AT_prototyped,
						DwarfForm.DW_FORM_flag_present,
						null),
					new DwarfAbbreviationAttribute(
						DwarfAttributeName.DW_AT_low_pc.getValue(),
						DwarfAttributeName.DW_AT_low_pc,
						DwarfForm.DW_FORM_addr,
						null),
					new DwarfAbbreviationAttribute(
						DwarfAttributeName.DW_AT_high_pc.getValue(),
						DwarfAttributeName.DW_AT_high_pc,
						DwarfForm.DW_FORM_data4,
						null),
					new DwarfAbbreviationAttribute(
						DwarfAttributeName.DW_AT_type.getValue(),
						DwarfAttributeName.DW_AT_type,
						DwarfForm.DW_FORM_ref4,
						null))));

		declarations.put(ABBREV_CODE_SUBPROGRAM_UNTYPED_DEFINITION,
			new DwarfAbbreviationDeclaration(
				ABBREV_CODE_SUBPROGRAM_UNTYPED_DEFINITION,
				DwarfTag.DW_TAG_subprogram.getValue(),
				DwarfTag.DW_TAG_subprogram,
				true,
				List.of(
					new DwarfAbbreviationAttribute(
						DwarfAttributeName.DW_AT_name.getValue(),
						DwarfAttributeName.DW_AT_name,
						DwarfForm.DW_FORM_strp,
						null),
					new DwarfAbbreviationAttribute(
						DwarfAttributeName.DW_AT_external.getValue(),
						DwarfAttributeName.DW_AT_external,
						DwarfForm.DW_FORM_flag_present,
						null),
					new DwarfAbbreviationAttribute(
						DwarfAttributeName.DW_AT_prototyped.getValue(),
						DwarfAttributeName.DW_AT_prototyped,
						DwarfForm.DW_FORM_flag_present,
						null),
					new DwarfAbbreviationAttribute(
						DwarfAttributeName.DW_AT_low_pc.getValue(),
						DwarfAttributeName.DW_AT_low_pc,
						DwarfForm.DW_FORM_addr,
						null),
					new DwarfAbbreviationAttribute(
						DwarfAttributeName.DW_AT_high_pc.getValue(),
						DwarfAttributeName.DW_AT_high_pc,
						DwarfForm.DW_FORM_data4,
						null))));

		declarations.put(ABBREV_CODE_FORMAL_PARAMETER_TYPED,
			new DwarfAbbreviationDeclaration(
				ABBREV_CODE_FORMAL_PARAMETER_TYPED,
				DwarfTag.DW_TAG_formal_parameter.getValue(),
				DwarfTag.DW_TAG_formal_parameter,
				false,
				List.of(
					new DwarfAbbreviationAttribute(
						DwarfAttributeName.DW_AT_name.getValue(),
						DwarfAttributeName.DW_AT_name,
						DwarfForm.DW_FORM_string,
						null),
					new DwarfAbbreviationAttribute(
						DwarfAttributeName.DW_AT_type.getValue(),
						DwarfAttributeName.DW_AT_type,
						DwarfForm.DW_FORM_ref4,
						null))));

		declarations.put(ABBREV_CODE_FORMAL_PARAMETER_UNTYPED,
			new DwarfAbbreviationDeclaration(
				ABBREV_CODE_FORMAL_PARAMETER_UNTYPED,
				DwarfTag.DW_TAG_formal_parameter.getValue(),
				DwarfTag.DW_TAG_formal_parameter,
				false,
				List.of(new DwarfAbbreviationAttribute(
					DwarfAttributeName.DW_AT_name.getValue(),
					DwarfAttributeName.DW_AT_name,
					DwarfForm.DW_FORM_string,
					null))));

		declarations.put(ABBREV_CODE_STRUCTURE_TYPE,
			new DwarfAbbreviationDeclaration(
				ABBREV_CODE_STRUCTURE_TYPE,
				DwarfTag.DW_TAG_structure_type.getValue(),
				DwarfTag.DW_TAG_structure_type,
				true,
				List.of(
					new DwarfAbbreviationAttribute(
						DwarfAttributeName.DW_AT_name.getValue(),
						DwarfAttributeName.DW_AT_name,
						DwarfForm.DW_FORM_strp,
						null),
					new DwarfAbbreviationAttribute(
						DwarfAttributeName.DW_AT_byte_size.getValue(),
						DwarfAttributeName.DW_AT_byte_size,
						DwarfForm.DW_FORM_data4,
						null))));

		declarations.put(ABBREV_CODE_UNION_TYPE,
			new DwarfAbbreviationDeclaration(
				ABBREV_CODE_UNION_TYPE,
				DwarfTag.DW_TAG_union_type.getValue(),
				DwarfTag.DW_TAG_union_type,
				true,
				List.of(
					new DwarfAbbreviationAttribute(
						DwarfAttributeName.DW_AT_name.getValue(),
						DwarfAttributeName.DW_AT_name,
						DwarfForm.DW_FORM_strp,
						null),
					new DwarfAbbreviationAttribute(
						DwarfAttributeName.DW_AT_byte_size.getValue(),
						DwarfAttributeName.DW_AT_byte_size,
						DwarfForm.DW_FORM_data4,
						null))));

		declarations.put(ABBREV_CODE_STRUCTURE_DECLARATION,
			new DwarfAbbreviationDeclaration(
				ABBREV_CODE_STRUCTURE_DECLARATION,
				DwarfTag.DW_TAG_structure_type.getValue(),
				DwarfTag.DW_TAG_structure_type,
				false,
				List.of(
					new DwarfAbbreviationAttribute(
						DwarfAttributeName.DW_AT_name.getValue(),
						DwarfAttributeName.DW_AT_name,
						DwarfForm.DW_FORM_strp,
						null),
					new DwarfAbbreviationAttribute(
						DwarfAttributeName.DW_AT_declaration.getValue(),
						DwarfAttributeName.DW_AT_declaration,
						DwarfForm.DW_FORM_flag_present,
						null))));

		declarations.put(ABBREV_CODE_UNION_DECLARATION,
			new DwarfAbbreviationDeclaration(
				ABBREV_CODE_UNION_DECLARATION,
				DwarfTag.DW_TAG_union_type.getValue(),
				DwarfTag.DW_TAG_union_type,
				false,
				List.of(
					new DwarfAbbreviationAttribute(
						DwarfAttributeName.DW_AT_name.getValue(),
						DwarfAttributeName.DW_AT_name,
						DwarfForm.DW_FORM_strp,
						null),
					new DwarfAbbreviationAttribute(
						DwarfAttributeName.DW_AT_declaration.getValue(),
						DwarfAttributeName.DW_AT_declaration,
						DwarfForm.DW_FORM_flag_present,
						null))));

		declarations.put(ABBREV_CODE_MEMBER_TYPED,
			new DwarfAbbreviationDeclaration(
				ABBREV_CODE_MEMBER_TYPED,
				DwarfTag.DW_TAG_member.getValue(),
				DwarfTag.DW_TAG_member,
				false,
				List.of(
					new DwarfAbbreviationAttribute(
						DwarfAttributeName.DW_AT_name.getValue(),
						DwarfAttributeName.DW_AT_name,
						DwarfForm.DW_FORM_string,
						null),
					new DwarfAbbreviationAttribute(
						DwarfAttributeName.DW_AT_type.getValue(),
						DwarfAttributeName.DW_AT_type,
						DwarfForm.DW_FORM_ref4,
						null),
					new DwarfAbbreviationAttribute(
						DwarfAttributeName.DW_AT_data_member_location.getValue(),
						DwarfAttributeName.DW_AT_data_member_location,
						DwarfForm.DW_FORM_data4,
						null))));

		declarations.put(ABBREV_CODE_MEMBER_UNTYPED,
			new DwarfAbbreviationDeclaration(
				ABBREV_CODE_MEMBER_UNTYPED,
				DwarfTag.DW_TAG_member.getValue(),
				DwarfTag.DW_TAG_member,
				false,
				List.of(
					new DwarfAbbreviationAttribute(
						DwarfAttributeName.DW_AT_name.getValue(),
						DwarfAttributeName.DW_AT_name,
						DwarfForm.DW_FORM_string,
						null),
					new DwarfAbbreviationAttribute(
						DwarfAttributeName.DW_AT_data_member_location.getValue(),
						DwarfAttributeName.DW_AT_data_member_location,
						DwarfForm.DW_FORM_data4,
						null))));

		declarations.put(ABBREV_CODE_SUBROUTINE_TYPE_TYPED,
			new DwarfAbbreviationDeclaration(
				ABBREV_CODE_SUBROUTINE_TYPE_TYPED,
				DwarfTag.DW_TAG_subroutine_type.getValue(),
				DwarfTag.DW_TAG_subroutine_type,
				true,
				List.of(new DwarfAbbreviationAttribute(
					DwarfAttributeName.DW_AT_type.getValue(),
					DwarfAttributeName.DW_AT_type,
					DwarfForm.DW_FORM_ref4,
					null))));

		declarations.put(ABBREV_CODE_SUBROUTINE_TYPE_VOID,
			new DwarfAbbreviationDeclaration(
				ABBREV_CODE_SUBROUTINE_TYPE_VOID,
				DwarfTag.DW_TAG_subroutine_type.getValue(),
				DwarfTag.DW_TAG_subroutine_type,
				true,
				List.of()));

		declarations.put(ABBREV_CODE_SUBROUTINE_FORMAL_PARAMETER,
			new DwarfAbbreviationDeclaration(
				ABBREV_CODE_SUBROUTINE_FORMAL_PARAMETER,
				DwarfTag.DW_TAG_formal_parameter.getValue(),
				DwarfTag.DW_TAG_formal_parameter,
				false,
				List.of(new DwarfAbbreviationAttribute(
					DwarfAttributeName.DW_AT_type.getValue(),
					DwarfAttributeName.DW_AT_type,
					DwarfForm.DW_FORM_ref4,
					null))));

		return new DwarfAbbreviationTable(declarations);
	}

	private static DwarfDebugInfo createDebugInfo(ByteOrder byteOrder, Program program,
			ProjectedModule module) {
		int addressSize = program.getDefaultPointerSize();

		Map<ProjectedType, DieSpec> typeSpecsByType = new LinkedHashMap<>();
		List<DieSpec> typeSpecs = new ArrayList<>();
		List<ProjectedType> orderedTypes = module.types()
				.stream()
				.sorted(Comparator.comparing(ProjectedType::getDisplayName))
				.toList();
		for (ProjectedType type : orderedTypes) {
			DieSpec spec = createTypeDieSpec(type);
			typeSpecsByType.put(type, spec);
			typeSpecs.add(spec);
		}

		List<DieSpec> children = new ArrayList<>();
		children.addAll(typeSpecs);

		for (ProjectedGlobal global : module.globals()) {
			List<AttributeSpec> attributes = new ArrayList<>();
			attributes.add(new AttributeSpec(DwarfAttributeName.DW_AT_name, DwarfForm.DW_FORM_strp,
				global.name()));
			attributes.add(new AttributeSpec(DwarfAttributeName.DW_AT_external,
				DwarfForm.DW_FORM_flag_present, Boolean.TRUE));
			long abbreviationCode = ABBREV_CODE_VARIABLE_UNTYPED;
			if (global.type() != null) {
				abbreviationCode = ABBREV_CODE_VARIABLE_TYPED;
				attributes.add(
					new AttributeSpec(DwarfAttributeName.DW_AT_type, DwarfForm.DW_FORM_ref4,
						global.type()));
			}
			children.add(new DieSpec(abbreviationCode, DwarfTag.DW_TAG_variable, false,
				attributes, List.of()));
		}

		for (ProjectedFunction function : module.functions()) {
			List<DieSpec> parameterDies = new ArrayList<>();
			int paramIndex = 0;
			boolean isDeclarationOnly = function.size() == 0;
			for (ProjectedParameter parameter : function.parameters()) {
				String parameterName = parameter.name();
				if (parameterName == null || parameterName.isBlank()) {
					parameterName = "arg" + paramIndex;
				}
				List<AttributeSpec> parameterAttributes = new ArrayList<>();
				parameterAttributes.add(new AttributeSpec(DwarfAttributeName.DW_AT_name,
					DwarfForm.DW_FORM_string, parameterName));

				long parameterAbbrevCode = ABBREV_CODE_FORMAL_PARAMETER_UNTYPED;
				if (parameter.type() != null) {
					parameterAbbrevCode = ABBREV_CODE_FORMAL_PARAMETER_TYPED;
					parameterAttributes.add(new AttributeSpec(DwarfAttributeName.DW_AT_type,
						DwarfForm.DW_FORM_ref4, parameter.type()));
				}

				parameterDies.add(new DieSpec(parameterAbbrevCode,
					DwarfTag.DW_TAG_formal_parameter, false, parameterAttributes, List.of()));
				paramIndex++;
			}

			List<AttributeSpec> functionAttributes = new ArrayList<>();
			functionAttributes.add(new AttributeSpec(DwarfAttributeName.DW_AT_name,
				DwarfForm.DW_FORM_strp, function.name()));
			functionAttributes.add(new AttributeSpec(DwarfAttributeName.DW_AT_external,
				DwarfForm.DW_FORM_flag_present, Boolean.TRUE));
			functionAttributes.add(new AttributeSpec(DwarfAttributeName.DW_AT_prototyped,
				DwarfForm.DW_FORM_flag_present, Boolean.TRUE));

			long functionAbbrevCode = isDeclarationOnly ? ABBREV_CODE_SUBPROGRAM_UNTYPED
					: ABBREV_CODE_SUBPROGRAM_UNTYPED_DEFINITION;
			if (isDeclarationOnly) {
				functionAttributes.add(new AttributeSpec(DwarfAttributeName.DW_AT_declaration,
					DwarfForm.DW_FORM_flag_present, Boolean.TRUE));
			}
			else {
				functionAttributes.add(new AttributeSpec(DwarfAttributeName.DW_AT_low_pc,
					DwarfForm.DW_FORM_addr, function.entryOffset()));
				functionAttributes.add(new AttributeSpec(DwarfAttributeName.DW_AT_high_pc,
					DwarfForm.DW_FORM_data4, function.size()));
			}
			if (function.returnType() != null) {
				functionAbbrevCode = isDeclarationOnly ? ABBREV_CODE_SUBPROGRAM_TYPED
						: ABBREV_CODE_SUBPROGRAM_TYPED_DEFINITION;
				functionAttributes.add(new AttributeSpec(DwarfAttributeName.DW_AT_type,
					DwarfForm.DW_FORM_ref4, function.returnType()));
			}

			children.add(new DieSpec(functionAbbrevCode, DwarfTag.DW_TAG_subprogram, true,
				functionAttributes, parameterDies));
		}

		DieSpec rootSpec = new DieSpec(
			ABBREV_CODE_COMPILE_UNIT,
			DwarfTag.DW_TAG_compile_unit,
			true,
			List.of(
				new AttributeSpec(DwarfAttributeName.DW_AT_producer, DwarfForm.DW_FORM_strp,
					"ghidra-delinker-extension synthetic DWARF"),
				new AttributeSpec(DwarfAttributeName.DW_AT_language, DwarfForm.DW_FORM_data2,
					Long.valueOf(DwarfLanguage.DW_LANG_C11.getValue())),
				new AttributeSpec(DwarfAttributeName.DW_AT_name, DwarfForm.DW_FORM_strp,
					program.getName()),
				new AttributeSpec(DwarfAttributeName.DW_AT_comp_dir, DwarfForm.DW_FORM_strp,
					".")),
			children);

		DwarfStringTableBuilder stringTableBuilder = new DwarfStringTableBuilder();
		addStringAttributes(stringTableBuilder, rootSpec);
		DwarfStringTable debugStrings = stringTableBuilder.build();

		long initialOffset = Integer.BYTES + compilationUnitHeaderSize(DwarfVersion.DWARF4, false);
		assignOffsets(rootSpec, initialOffset, addressSize);

		Map<ProjectedType, Long> typeOffsets = new LinkedHashMap<>();
		for (ProjectedType type : orderedTypes) {
			DieSpec spec = typeSpecsByType.get(type);
			if (spec != null) {
				typeOffsets.put(type, spec.offset());
			}
		}

		DwarfDie rootDie = materializeDie(rootSpec, debugStrings, typeOffsets);
		DwarfCompilationUnit unit = new DwarfCompilationUnit(
			0,
			new DwarfCompilationUnitHeader(0, false, DwarfVersion.DWARF4, null, 0,
				addressSize),
			List.of(rootDie));

		return new DwarfDebugInfo(
			byteOrder,
			createAbbreviationTable(),
			debugStrings,
			null,
			List.of(unit));
	}

	private static DieSpec createTypeDieSpec(ProjectedType type) {
		if (type instanceof ProjectedBaseType baseType) {
			return new DieSpec(
				ABBREV_CODE_BASE_TYPE,
				DwarfTag.DW_TAG_base_type,
				false,
				List.of(
					new AttributeSpec(DwarfAttributeName.DW_AT_name, DwarfForm.DW_FORM_strp,
						baseType.getDisplayName()),
					new AttributeSpec(DwarfAttributeName.DW_AT_byte_size, DwarfForm.DW_FORM_data1,
						Long.valueOf(baseType.getByteSize())),
					new AttributeSpec(DwarfAttributeName.DW_AT_encoding, DwarfForm.DW_FORM_data1,
						Long.valueOf(baseType.getEncoding().getValue()))),
				List.of());
		}

		if (type instanceof ProjectedPointerType pointerType) {
			return new DieSpec(
				ABBREV_CODE_POINTER_TYPE,
				DwarfTag.DW_TAG_pointer_type,
				false,
				List.of(
					new AttributeSpec(DwarfAttributeName.DW_AT_byte_size, DwarfForm.DW_FORM_data1,
						Long.valueOf(pointerType.getByteSize())),
					new AttributeSpec(DwarfAttributeName.DW_AT_type, DwarfForm.DW_FORM_ref4,
						pointerType.getPointeeType())),
				List.of());
		}

		if (type instanceof ProjectedConstType constType) {
			return new DieSpec(
				ABBREV_CODE_CONST_TYPE,
				DwarfTag.DW_TAG_const_type,
				false,
				List.of(new AttributeSpec(DwarfAttributeName.DW_AT_type, DwarfForm.DW_FORM_ref4,
					constType.getBaseType())),
				List.of());
		}

		if (type instanceof ProjectedArrayType arrayType) {
			ArrayEncoding arrayEncoding = flattenArrayEncoding(arrayType);
			List<DieSpec> subrangeDies = new ArrayList<>();
			for (Integer upperBound : arrayEncoding.upperBounds()) {
				subrangeDies.add(new DieSpec(
					ABBREV_CODE_SUBRANGE_TYPE,
					DwarfTag.DW_TAG_subrange_type,
					false,
					List.of(
						new AttributeSpec(DwarfAttributeName.DW_AT_lower_bound,
							DwarfForm.DW_FORM_data4, Long.valueOf(0)),
						new AttributeSpec(DwarfAttributeName.DW_AT_upper_bound,
							DwarfForm.DW_FORM_data4, Long.valueOf(upperBound))),
					List.of()));
			}
			return new DieSpec(
				ABBREV_CODE_ARRAY_TYPE,
				DwarfTag.DW_TAG_array_type,
				true,
				List.of(
					new AttributeSpec(DwarfAttributeName.DW_AT_type, DwarfForm.DW_FORM_ref4,
						arrayEncoding.elementType())),
				subrangeDies);
		}

		if (type instanceof ProjectedStructType structType) {
			DwarfTag tag = structType.getKind() == CompositeKind.STRUCT
					? DwarfTag.DW_TAG_structure_type
					: DwarfTag.DW_TAG_union_type;
			long abbrevCode = structType.getKind() == CompositeKind.STRUCT
					? ABBREV_CODE_STRUCTURE_TYPE
					: ABBREV_CODE_UNION_TYPE;

			List<AttributeSpec> structAttrs = List.of(
				new AttributeSpec(DwarfAttributeName.DW_AT_name, DwarfForm.DW_FORM_strp,
					structType.getName()),
				new AttributeSpec(DwarfAttributeName.DW_AT_byte_size, DwarfForm.DW_FORM_data4,
					(long) structType.getByteSize()));

			List<DieSpec> memberDies = new ArrayList<>();
			for (ProjectedStructField field : structType.getFields()) {
				List<AttributeSpec> memberAttrs = new ArrayList<>();
				memberAttrs.add(new AttributeSpec(DwarfAttributeName.DW_AT_name,
					DwarfForm.DW_FORM_string, field.name()));
				long memberAbbrevCode;
				if (field.type() != null) {
					memberAbbrevCode = ABBREV_CODE_MEMBER_TYPED;
					memberAttrs.add(new AttributeSpec(DwarfAttributeName.DW_AT_type,
						DwarfForm.DW_FORM_ref4, field.type()));
				}
				else {
					memberAbbrevCode = ABBREV_CODE_MEMBER_UNTYPED;
				}
				memberAttrs.add(new AttributeSpec(DwarfAttributeName.DW_AT_data_member_location,
					DwarfForm.DW_FORM_data4, (long) field.byteOffset()));
				memberDies.add(new DieSpec(memberAbbrevCode, DwarfTag.DW_TAG_member, false,
					memberAttrs, List.of()));
			}
			return new DieSpec(abbrevCode, tag, true, structAttrs, memberDies);
		}

		if (type instanceof ProjectedOpaqueType opaqueType) {
			DwarfTag tag = opaqueType.getKind() == CompositeKind.STRUCT
					? DwarfTag.DW_TAG_structure_type
					: DwarfTag.DW_TAG_union_type;
			long abbrevCode = opaqueType.getKind() == CompositeKind.STRUCT
					? ABBREV_CODE_STRUCTURE_DECLARATION
					: ABBREV_CODE_UNION_DECLARATION;

			return new DieSpec(
				abbrevCode,
				tag,
				false,
				List.of(
					new AttributeSpec(DwarfAttributeName.DW_AT_name, DwarfForm.DW_FORM_strp,
						opaqueType.getName()),
					new AttributeSpec(DwarfAttributeName.DW_AT_declaration,
						DwarfForm.DW_FORM_flag_present, Boolean.TRUE)),
				List.of());
		}

		if (type instanceof ProjectedFunctionType funcType) {
			long abbrevCode = funcType.returnType() != null
					? ABBREV_CODE_SUBROUTINE_TYPE_TYPED
					: ABBREV_CODE_SUBROUTINE_TYPE_VOID;
			List<AttributeSpec> subroutineAttrs = new ArrayList<>();
			if (funcType.returnType() != null) {
				subroutineAttrs.add(new AttributeSpec(DwarfAttributeName.DW_AT_type,
					DwarfForm.DW_FORM_ref4, funcType.returnType()));
			}
			List<DieSpec> paramDies = new ArrayList<>();
			for (ProjectedType paramType : funcType.parameterTypes()) {
				if (paramType == null) {
					continue;
				}
				paramDies.add(new DieSpec(
					ABBREV_CODE_SUBROUTINE_FORMAL_PARAMETER,
					DwarfTag.DW_TAG_formal_parameter,
					false,
					List.of(new AttributeSpec(DwarfAttributeName.DW_AT_type, DwarfForm.DW_FORM_ref4,
						paramType)),
					List.of()));
			}
			return new DieSpec(abbrevCode, DwarfTag.DW_TAG_subroutine_type, true, subroutineAttrs,
				paramDies);
		}

		throw new IllegalArgumentException("Unsupported projected type: " + type.getClass());
	}

	private static DwarfDie materializeDie(DieSpec spec, DwarfStringTable strings,
			Map<ProjectedType, Long> typeOffsets) {
		List<DwarfDieAttribute> attributes = new ArrayList<>();
		for (AttributeSpec attribute : spec.attributes()) {
			attributes.add(new DwarfDieAttribute(
				attribute.name().getValue(),
				attribute.name(),
				attribute.form(),
				toDwarfValue(attribute, strings, typeOffsets)));
		}

		List<DwarfDie> children = new ArrayList<>();
		for (DieSpec childSpec : spec.children()) {
			children.add(materializeDie(childSpec, strings, typeOffsets));
		}

		return new DwarfDie(
			spec.offset(),
			spec.abbreviationCode(),
			spec.tag().getValue(),
			spec.tag(),
			attributes,
			children);
	}

	private static DwarfValue toDwarfValue(AttributeSpec attribute, DwarfStringTable strings,
			Map<ProjectedType, Long> typeOffsets) {
		Object payload = attribute.payload();
		switch (attribute.form()) {
			case DW_FORM_addr:
				return new DwarfAddressValue(((Number) payload).longValue());
			case DW_FORM_strp:
				return stringRef(strings, (String) payload);
			case DW_FORM_string:
				return new DwarfStringValue((String) payload);
			case DW_FORM_data1:
			case DW_FORM_data2:
			case DW_FORM_data4:
			case DW_FORM_data8:
				return new DwarfUnsignedValue(((Number) payload).longValue());
			case DW_FORM_flag_present:
				return new DwarfFlagValue(true, true);
			case DW_FORM_ref4:
				ProjectedType targetType = (ProjectedType) payload;
				Long referencedOffset = typeOffsets.get(targetType);
				if (referencedOffset == null) {
					throw new IllegalArgumentException(
						"Missing type offset for projected type: " + targetType.getDisplayName());
				}
				return new DwarfReferenceValue(referencedOffset);
			default:
				throw new IllegalArgumentException(
					"Unsupported attribute form: " + attribute.form());
		}
	}

	private static void addStringAttributes(DwarfStringTableBuilder builder, DieSpec spec) {
		for (AttributeSpec attribute : spec.attributes()) {
			if (attribute.form() == DwarfForm.DW_FORM_strp) {
				builder.add((String) attribute.payload());
			}
		}
		for (DieSpec child : spec.children()) {
			addStringAttributes(builder, child);
		}
	}

	private static long assignOffsets(DieSpec spec, long offset, int addressSize) {
		spec.setOffset(offset);
		long size = uleb128Length(spec.abbreviationCode());
		for (AttributeSpec attribute : spec.attributes()) {
			size += attributeEncodedLength(attribute, addressSize);
		}
		long nextOffset = offset + size;
		if (spec.hasChildren()) {
			for (DieSpec child : spec.children()) {
				nextOffset = assignOffsets(child, nextOffset, addressSize);
			}
			nextOffset += 1; // End-of-children marker.
		}
		return nextOffset;
	}

	private static int compilationUnitHeaderSize(DwarfVersion version, boolean dwarf64) {
		if (version.isAtLeast(DwarfVersion.DWARF5)) {
			return dwarf64 ? 13 : 9;
		}
		return dwarf64 ? 14 : 7;
	}

	private static int attributeEncodedLength(AttributeSpec attribute, int addressSize) {
		switch (attribute.form()) {
			case DW_FORM_addr:
				return addressSize;
			case DW_FORM_data1:
				return 1;
			case DW_FORM_data2:
				return 2;
			case DW_FORM_data4:
			case DW_FORM_ref4:
			case DW_FORM_strp:
				return 4;
			case DW_FORM_data8:
				return 8;
			case DW_FORM_string:
				return ((String) attribute.payload()).getBytes(StandardCharsets.UTF_8).length + 1;
			case DW_FORM_flag_present:
				return 0;
			default:
				throw new IllegalArgumentException("Unsupported form for offset planning: " +
					attribute.form());
		}
	}

	private static int uleb128Length(long value) {
		int length = 1;
		long current = value >>> 7;
		while (current != 0) {
			length++;
			current >>>= 7;
		}
		return length;
	}

	static ProjectedType getInnermostArrayElementType(ProjectedArrayType arrayType) {
		ProjectedType elementType = arrayType;
		while (elementType instanceof ProjectedArrayType nestedArrayType) {
			elementType = nestedArrayType.getElementType();
		}
		return elementType;
	}

	static List<Integer> getArrayUpperBounds(ProjectedArrayType arrayType) {
		List<Integer> upperBounds = new ArrayList<>();
		ProjectedType elementType = arrayType;
		while (elementType instanceof ProjectedArrayType nestedArrayType) {
			upperBounds.add(nestedArrayType.getElementCount() - 1);
			elementType = nestedArrayType.getElementType();
		}
		return upperBounds;
	}

	private static ArrayEncoding flattenArrayEncoding(ProjectedArrayType arrayType) {
		return new ArrayEncoding(getInnermostArrayElementType(arrayType),
			getArrayUpperBounds(arrayType));
	}

	private record AttributeSpec(DwarfAttributeName name, DwarfForm form, Object payload) {}

	private record ArrayEncoding(ProjectedType elementType, List<Integer> upperBounds) {}

	private static final class DieSpec {
		private final long abbreviationCode;
		private final DwarfTag tag;
		private final boolean hasChildren;
		private final List<AttributeSpec> attributes;
		private final List<DieSpec> children;
		private long offset;

		DieSpec(long abbreviationCode, DwarfTag tag, boolean hasChildren,
				List<AttributeSpec> attributes, List<DieSpec> children) {
			this.abbreviationCode = abbreviationCode;
			this.tag = tag;
			this.hasChildren = hasChildren;
			this.attributes = attributes;
			this.children = children;
		}

		long abbreviationCode() {
			return abbreviationCode;
		}

		DwarfTag tag() {
			return tag;
		}

		boolean hasChildren() {
			return hasChildren;
		}

		List<AttributeSpec> attributes() {
			return attributes;
		}

		List<DieSpec> children() {
			return children;
		}

		long offset() {
			return offset;
		}

		void setOffset(long offset) {
			this.offset = offset;
		}
	}

	private static DwarfStringReferenceValue stringRef(DwarfStringTable table, String value) {
		for (Map.Entry<Long, String> entry : table.getEntriesByOffset().entrySet()) {
			if (entry.getValue().equals(value)) {
				return new DwarfStringReferenceValue(entry.getKey(), value, false);
			}
		}
		throw new IllegalArgumentException("Missing DWARF string table value: " + value);
	}

	private static final class DwarfStringTableBuilder {
		private final Map<Long, String> entriesByOffset = new LinkedHashMap<>();
		private long nextOffset = 0;

		DwarfStringTableBuilder() {
			add("");
		}

		long add(String value) {
			for (Map.Entry<Long, String> entry : entriesByOffset.entrySet()) {
				if (entry.getValue().equals(value)) {
					return entry.getKey();
				}
			}

			long offset = nextOffset;
			entriesByOffset.put(offset, value);
			nextOffset += value.getBytes(java.nio.charset.StandardCharsets.UTF_8).length + 1L;
			return offset;
		}

		DwarfStringTable build() {
			return new DwarfStringTable(entriesByOffset);
		}
	}
}
