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

import java.util.ArrayDeque;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.Set;

import ghidra.app.util.ProgramUtil;
import ghidra.app.util.SymbolInformation;
import ghidra.app.util.SymbolPreference;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.data.Array;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeComponent;
import ghidra.program.model.data.FunctionDefinition;
import ghidra.program.model.data.ParameterDefinition;
import ghidra.program.model.data.Pointer;
import ghidra.program.model.data.Structure;
import ghidra.program.model.data.TypeDef;
import ghidra.program.model.data.Union;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Symbol;

/**
 * Computes the set of DataTypes eligible for full projection.
 */
public class TypeInclusionPolicy {
	public enum SeedMode {
		DEFINED,
		REFERENCED,
		FULL
	}

	public enum PropagationMode {
		VALUE,
		REFERENCE
	}

	public Set<DataType> computeInclusionSet(Program program, AddressSetView fileSet,
			SymbolPreference symbolNamePreference, SeedMode seedMode,
			PropagationMode propagationMode) {
		if (seedMode == SeedMode.FULL) {
			return null;
		}

		Set<DataType> visited = Collections.newSetFromMap(new IdentityHashMap<>());
		ArrayDeque<DataType> worklist = new ArrayDeque<>();

		enqueueDefinedSeeds(program, fileSet, symbolNamePreference, worklist);
		if (seedMode == SeedMode.REFERENCED) {
			enqueueReferencedSeeds(program, fileSet, symbolNamePreference, worklist);
		}

		while (!worklist.isEmpty()) {
			DataType current = normalizeDataType(worklist.removeFirst());
			if (current == null || visited.contains(current)) {
				continue;
			}

			visited.add(current);
			if (current instanceof Pointer pointer) {
				if (propagationMode == PropagationMode.REFERENCE) {
					enqueue(worklist, pointer.getDataType());
				}
			}
			else if (current instanceof Array arrayType) {
				enqueue(worklist, arrayType.getDataType());
			}
			else if (current instanceof Structure structureType) {
				for (DataTypeComponent component : structureType.getDefinedComponents()) {
					enqueue(worklist, component.getDataType());
				}
			}
			else if (current instanceof Union unionType) {
				for (DataTypeComponent component : unionType.getDefinedComponents()) {
					enqueue(worklist, component.getDataType());
				}
			}
			else if (current instanceof FunctionDefinition functionDefinition) {
				enqueue(worklist, functionDefinition.getReturnType());
				for (ParameterDefinition parameterDefinition : functionDefinition.getArguments()) {
					enqueue(worklist, parameterDefinition.getDataType());
				}
			}
		}

		return visited;
	}

	private void enqueueDefinedSeeds(Program program, AddressSetView fileSet,
			SymbolPreference symbolNamePreference, ArrayDeque<DataType> worklist) {
		for (SymbolInformation symbolInformation : ProgramUtil
				.getSectionSymbols(program, fileSet, symbolNamePreference)
				.values()) {
			Symbol symbol = symbolInformation.getSymbol();
			if (symbol.getObject() instanceof Function) {
				continue;
			}
			Data data = program.getListing().getDataAt(symbol.getAddress());
			if (data != null) {
				enqueue(worklist, data.getDataType());
			}
		}

		for (Function function : program.getFunctionManager().getFunctions(true)) {
			if (!fileSet.contains(function.getEntryPoint())) {
				continue;
			}
			enqueue(worklist, function.getReturnType());
			for (Parameter parameter : function.getParameters()) {
				enqueue(worklist, parameter.getDataType());
			}
		}
	}

	private void enqueueReferencedSeeds(Program program, AddressSetView fileSet,
			SymbolPreference symbolNamePreference, ArrayDeque<DataType> worklist) {
		for (Address address : ProgramUtil
				.getExternalSymbols(program, fileSet, symbolNamePreference)
				.keySet()) {
			Function function = program.getFunctionManager().getFunctionAt(address);
			if (function == null) {
				continue;
			}
			enqueue(worklist, function.getReturnType());
			for (Parameter parameter : function.getParameters()) {
				enqueue(worklist, parameter.getDataType());
			}
		}
	}

	private void enqueue(ArrayDeque<DataType> worklist, DataType dataType) {
		DataType normalized = normalizeDataType(dataType);
		if (normalized != null) {
			worklist.add(normalized);
		}
	}

	private DataType normalizeDataType(DataType dataType) {
		if (dataType == null) {
			return null;
		}
		while (dataType instanceof TypeDef typeDef) {
			DataType baseType = typeDef.getBaseDataType();
			if (baseType == null || baseType == dataType) {
				break;
			}
			dataType = baseType;
		}
		return dataType;
	}
}