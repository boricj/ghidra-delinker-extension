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

import ghidra.app.util.exporter.elf.debug.model.ProjectedType;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import ghidra.app.util.ProgramUtil;
import ghidra.app.util.SymbolInformation;
import ghidra.app.util.SymbolPreference;
import ghidra.app.util.exporter.elf.debug.TypeInclusionPolicy.PropagationMode;
import ghidra.app.util.exporter.elf.debug.TypeInclusionPolicy.SeedMode;
import ghidra.app.util.exporter.elf.debug.model.ProjectedDiagnostic;
import ghidra.app.util.exporter.elf.debug.model.ProjectedFunction;
import ghidra.app.util.exporter.elf.debug.model.ProjectedGlobal;
import ghidra.app.util.exporter.elf.debug.model.ProjectedModule;
import ghidra.app.util.exporter.elf.debug.model.ProjectedParameter;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.data.DataType;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Symbol;

import java.util.Set;

/**
 * Extracts a minimal debug semantic projection from a Ghidra program and address set.
 */
public class ElfDebugProjectionBuilder {
	private final SeedMode seedMode;
	private final PropagationMode propagationMode;

	public ElfDebugProjectionBuilder() {
		this(SeedMode.FULL, PropagationMode.VALUE);
	}

	public ElfDebugProjectionBuilder(SeedMode seedMode, PropagationMode propagationMode) {
		this.seedMode = seedMode;
		this.propagationMode = propagationMode;
	}

	public ProjectedModule project(Program program, AddressSetView fileSet,
			SymbolPreference symbolNamePreference) {
		Set<DataType> inclusionSet = new TypeInclusionPolicy().computeInclusionSet(program,
			fileSet, symbolNamePreference, seedMode, propagationMode);
		TypeResolver typeResolver = new TypeResolver(inclusionSet);
		List<ProjectedDiagnostic> diagnostics = new ArrayList<>();
		List<ProjectedGlobal> globals = projectGlobals(program, fileSet, symbolNamePreference,
			diagnostics, typeResolver);
		List<ProjectedFunction> functions = projectFunctions(program, fileSet, symbolNamePreference,
			diagnostics,
			typeResolver);
		List<ProjectedType> types = typeResolver.getTypePool();
		return new ProjectedModule(globals, functions, types, diagnostics);
	}

	private List<ProjectedGlobal> projectGlobals(Program program, AddressSetView fileSet,
			SymbolPreference symbolNamePreference, List<ProjectedDiagnostic> diagnostics,
			TypeResolver typeResolver) {
		Map<Address, SymbolInformation> symbolsByAddress =
			ProgramUtil.getSectionSymbols(program, fileSet, symbolNamePreference);
		return symbolsByAddress.entrySet()
				.stream()
				.sorted(Map.Entry.comparingByKey(Comparator.comparingLong(Address::getOffset)))
				.filter(entry -> !(entry.getValue().getSymbol().getObject() instanceof Function))
				.map(entry -> mapProjectedGlobal(program, fileSet, entry.getValue(), diagnostics,
					typeResolver))
				.toList();
	}

	private ProjectedGlobal mapProjectedGlobal(Program program, AddressSetView fileSet,
			SymbolInformation symbolInformation, List<ProjectedDiagnostic> diagnostics,
			TypeResolver typeResolver) {
		Symbol symbol = symbolInformation.getSymbol();
		String name = symbolInformation.getName();
		long addressOffset = ProgramUtil.getOffsetWithinAddressSet(fileSet, symbol.getAddress());
		long size = 0;
		if (symbol.getObject() instanceof CodeUnit codeUnit) {
			size = codeUnit.getLength();
		}

		String typeName = null;
		ProjectedType type = null;
		Data data = program.getListing().getDataAt(symbol.getAddress());
		if (data != null) {
			DataType dataType = data.getDataType();
			typeName = safeTypeName(dataType);
			type = typeResolver.resolve(dataType);
		}
		else {
			diagnostics.add(new ProjectedDiagnostic("GLOBAL_TYPE_UNAVAILABLE",
				"No recoverable data type for global symbol '" + name + "'"));
		}

		return new ProjectedGlobal(name, addressOffset, size, typeName, type);
	}

	private List<ProjectedFunction> projectFunctions(Program program, AddressSetView fileSet,
			SymbolPreference symbolNamePreference,
			List<ProjectedDiagnostic> diagnostics, TypeResolver typeResolver) {
		Map<String, ProjectedFunction> functionsByName = new LinkedHashMap<>();

		for (Function function : program.getFunctionManager().getFunctions(true)) {
			if (!fileSet.contains(function.getEntryPoint())) {
				continue;
			}
			ProjectedFunction projected =
				mapProjectedFunction(function, fileSet, diagnostics, typeResolver);
			functionsByName.put(projected.name(), projected);
		}

		Map<Address, SymbolInformation> externalSymbols =
			ProgramUtil.getExternalSymbols(program, fileSet, symbolNamePreference);
		externalSymbols.entrySet()
				.stream()
				.sorted(Map.Entry.comparingByKey(Comparator.comparingLong(Address::getOffset)))
				.forEach(entry -> {
					SymbolInformation symbolInformation = entry.getValue();
					String functionName = symbolInformation.getName();
					if (functionsByName.containsKey(functionName)) {
						return;
					}

					Function externalFunction =
						program.getFunctionManager()
								.getFunctionAt(symbolInformation.getSymbol().getAddress());
					if (externalFunction == null) {
						return;
					}

					ProjectedFunction projected =
						mapProjectedExternalFunction(functionName, externalFunction, diagnostics,
							typeResolver);
					functionsByName.put(projected.name(), projected);
				});

		return new ArrayList<>(functionsByName.values());
	}

	private ProjectedFunction mapProjectedFunction(Function function, AddressSetView fileSet,
			List<ProjectedDiagnostic> diagnostics, TypeResolver typeResolver) {
		long entryOffset = function.getEntryPoint().getOffset();
		long size = function.getBody().getNumAddresses();
		if (size <= 0) {
			// Keep in-file functions as definitions even when Ghidra has no populated body range.
			size = 1;
		}
		DataType returnDataType = function.getReturnType();
		String returnTypeName = safeTypeName(returnDataType);
		ProjectedType returnType =
			returnDataType != null ? typeResolver.resolve(returnDataType) : null;
		List<ProjectedParameter> parameters = new ArrayList<>();
		for (Parameter parameter : function.getParameters()) {
			String parameterName = parameter.getName();
			DataType paramDataType = parameter.getDataType();
			String parameterTypeName = safeTypeName(paramDataType);
			ProjectedType paramType =
				paramDataType != null ? typeResolver.resolve(paramDataType) : null;
			if (parameterTypeName == null) {
				diagnostics.add(new ProjectedDiagnostic("FUNCTION_PARAMETER_TYPE_UNAVAILABLE",
					"No recoverable type for parameter '" + parameterName + "' in function '" +
						function.getName() + "'"));
			}
			parameters.add(new ProjectedParameter(parameterName, parameterTypeName, paramType));
		}

		return new ProjectedFunction(function.getName(), entryOffset, size,
			returnTypeName, parameters, returnType);
	}

	private ProjectedFunction mapProjectedExternalFunction(String name, Function function,
			List<ProjectedDiagnostic> diagnostics, TypeResolver typeResolver) {
		DataType returnDataType = function.getReturnType();
		String returnTypeName = safeTypeName(returnDataType);
		ProjectedType returnType =
			returnDataType != null ? typeResolver.resolve(returnDataType) : null;
		List<ProjectedParameter> parameters = new ArrayList<>();
		for (Parameter parameter : function.getParameters()) {
			String parameterName = parameter.getName();
			DataType paramDataType = parameter.getDataType();
			String parameterTypeName = safeTypeName(paramDataType);
			ProjectedType paramType =
				paramDataType != null ? typeResolver.resolve(paramDataType) : null;
			if (parameterTypeName == null) {
				diagnostics.add(new ProjectedDiagnostic("FUNCTION_PARAMETER_TYPE_UNAVAILABLE",
					"No recoverable type for parameter '" + parameterName + "' in function '" +
						name + "'"));
			}
			parameters.add(new ProjectedParameter(parameterName, parameterTypeName, paramType));
		}

		// External declarations do not have offsets in the exported object file.
		return new ProjectedFunction(name, 0L, 0L, returnTypeName, parameters, returnType);
	}

	private static String safeTypeName(DataType dataType) {
		if (dataType == null) {
			return null;
		}
		String displayName = dataType.getDisplayName();
		if (displayName == null || displayName.isBlank()) {
			return null;
		}
		return displayName;
	}
}
