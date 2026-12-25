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
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import ghidra.app.util.exporter.elf.debug.model.CompositeKind;
import ghidra.app.util.exporter.elf.debug.model.ProjectedArrayType;
import ghidra.app.util.exporter.elf.debug.model.ProjectedBaseType;
import ghidra.app.util.exporter.elf.debug.model.ProjectedBaseType.Encoding;
import ghidra.app.util.exporter.elf.debug.model.ProjectedFunctionType;
import ghidra.app.util.exporter.elf.debug.model.ProjectedOpaqueType;
import ghidra.app.util.exporter.elf.debug.model.ProjectedPointerType;
import ghidra.app.util.exporter.elf.debug.model.ProjectedStructField;
import ghidra.app.util.exporter.elf.debug.model.ProjectedStructType;
import ghidra.app.util.exporter.elf.debug.model.ProjectedType;
import ghidra.program.model.data.AbstractIntegerDataType;
import ghidra.program.model.data.Array;
import ghidra.program.model.data.CharDataType;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeComponent;
import ghidra.program.model.data.DoubleDataType;
import ghidra.program.model.data.FloatDataType;
import ghidra.program.model.data.FunctionDefinition;
import ghidra.program.model.data.ParameterDefinition;
import ghidra.program.model.data.Pointer;
import ghidra.program.model.data.Structure;
import ghidra.program.model.data.TypeDef;
import ghidra.program.model.data.Union;
import ghidra.program.model.data.VoidDataType;

/**
 * Resolves Ghidra DataTypes to canonical ProjectedType forms.
 * 
 * Builds a type pool identifying unique types and their representations,
 * enabling type deduplication and reference generation during DWARF emission.
 */
public class TypeResolver {
	// Cache keyed by Ghidra DataType identity to preserve object-level deduplication.
	private final Map<DataType, ProjectedType> typeCache = new IdentityHashMap<>();
	private final Set<DataType> inclusionSet;

	public TypeResolver() {
		this(null);
	}

	public TypeResolver(Set<DataType> inclusionSet) {
		this.inclusionSet = inclusionSet;
	}

	/**
	 * Resolve a Ghidra DataType to its canonical ProjectedType form.
	 * Returns null if the type is void or unresolvable.
	 */
	public ProjectedType resolve(DataType dataType) {
		DataType normalizedDataType = normalizeDataType(dataType);
		if (normalizedDataType == null) {
			return null;
		}

		ProjectedType cached = typeCache.get(normalizedDataType);
		if (cached != null) {
			return cached;
		}

		// Handle void specially
		if (normalizedDataType instanceof VoidDataType) {
			return resolveVoid(normalizedDataType);
		}

		// Handle pointers
		if (normalizedDataType instanceof Pointer ptr) {
			DataType pointeeType = normalizeDataType(ptr.getDataType());
			if (pointeeType != null) {
				ProjectedType pointeeProjected;
				if (shouldUseOpaquePointeeStub(pointeeType)) {
					pointeeProjected = resolveOpaqueComposite(pointeeType);
				}
				else {
					pointeeProjected = resolve(pointeeType);
				}
				if (pointeeProjected != null) {
					ProjectedType pointerType =
						new ProjectedPointerType(pointeeProjected, ptr.getLength());
					typeCache.put(normalizedDataType, pointerType);
					return pointerType;
				}
			}
			return null;
		}

		// Handle arrays
		if (normalizedDataType instanceof Array arrayDataType) {
			ProjectedType elementType = resolve(arrayDataType.getDataType());
			if (elementType == null) {
				return null;
			}
			ProjectedType arrayType =
				new ProjectedArrayType(elementType, arrayDataType.getNumElements());
			typeCache.put(normalizedDataType, arrayType);
			return arrayType;
		}

		// Handle composite types (struct / union)
		if (normalizedDataType instanceof Structure || normalizedDataType instanceof Union) {
			return resolveComposite(normalizedDataType);
		}

		// Handle function pointer signatures
		if (normalizedDataType instanceof FunctionDefinition funcDef) {
			return resolveFunctionDefinition(normalizedDataType, funcDef);
		}

		// Handle base types
		return resolveBaseType(normalizedDataType);
	}

	private ProjectedType resolveVoid(DataType dataType) {
		ProjectedType type = new ProjectedBaseType("void", Encoding.VOID, 0);
		typeCache.put(dataType, type);
		return type;
	}

	private ProjectedType resolveBaseType(DataType dataType) {
		String typeName = dataType.getDisplayName();
		int byteSize = dataType.getLength();

		if (dataType instanceof VoidDataType) {
			return resolveVoid(dataType);
		}

		if (dataType instanceof CharDataType) {
			// signed char vs unsigned char distinction
			if (typeName.contains("signed") || typeName.equals("signed char")) {
				ProjectedType type =
					new ProjectedBaseType(typeName, Encoding.SIGNED_CHAR, byteSize);
				typeCache.put(dataType, type);
				return type;
			}
			if (typeName.contains("unsigned") || typeName.equals("char")) {
				// Default char treatment
				ProjectedType type =
					new ProjectedBaseType(typeName, Encoding.UNSIGNED_CHAR, byteSize);
				typeCache.put(dataType, type);
				return type;
			}
			ProjectedType type = new ProjectedBaseType(typeName, Encoding.SIGNED_CHAR, byteSize);
			typeCache.put(dataType, type);
			return type;
		}

		if (dataType instanceof AbstractIntegerDataType) {
			boolean isSigned = !typeName.toLowerCase().contains("unsigned");
			Encoding encoding = isSigned ? Encoding.SIGNED : Encoding.UNSIGNED;
			ProjectedType type = new ProjectedBaseType(typeName, encoding, byteSize);
			typeCache.put(dataType, type);
			return type;
		}

		if (dataType instanceof FloatDataType) {
			ProjectedType type = new ProjectedBaseType(typeName, Encoding.FLOAT, byteSize);
			typeCache.put(dataType, type);
			return type;
		}

		if (dataType instanceof DoubleDataType) {
			ProjectedType type = new ProjectedBaseType(typeName, Encoding.FLOAT, byteSize);
			typeCache.put(dataType, type);
			return type;
		}

		// Default: treat as generic signed integer
		ProjectedType type = new ProjectedBaseType(typeName, Encoding.SIGNED, byteSize);
		typeCache.put(dataType, type);
		return type;
	}

	/**
	 * Resolve a struct or union DataType to a ProjectedStructType.
	 *
	 * <p>Uses a forward-declaration pattern: registers the (initially empty)
	 * ProjectedStructType in the cache before resolving its fields, so
	 * recursive references (e.g. a struct containing a pointer to itself)
	 * return the already-cached instance instead of stack-overflowing.
	 */
	private ProjectedStructType resolveComposite(DataType dataType) {
		CompositeKind kind = dataType instanceof Union ? CompositeKind.UNION : CompositeKind.STRUCT;
		ProjectedStructType placeholder =
			new ProjectedStructType(dataType.getName(), dataType.getLength(), kind);
		typeCache.put(dataType, placeholder);

		DataTypeComponent[] components = dataType instanceof Structure struct
				? struct.getDefinedComponents()
				: ((Union) dataType).getDefinedComponents();
		for (DataTypeComponent component : components) {
			String fieldName = component.getFieldName();
			if (fieldName == null) {
				fieldName = "_field_" + component.getOffset();
			}
			ProjectedType fieldType = resolve(component.getDataType());
			placeholder.addField(
				new ProjectedStructField(fieldName, fieldType, component.getOffset()));
		}
		return placeholder;
	}

	/**
	 * Resolve a FunctionDefinition to a ProjectedFunctionType.
	 *
	 * <p>Void-only parameter lists are normalised to an empty list.
	 */
	private ProjectedFunctionType resolveFunctionDefinition(DataType dataType,
			FunctionDefinition funcDef) {
		DataType retDT = funcDef.getReturnType();
		ProjectedType returnType = (retDT != null && !(retDT instanceof VoidDataType))
				? resolve(retDT)
				: null;
		List<ProjectedType> paramTypes = new ArrayList<>();
		for (ParameterDefinition param : funcDef.getArguments()) {
			DataType paramDT = param.getDataType();
			if (paramDT instanceof VoidDataType) {
				continue; // void parameter == no parameters in C
			}
			paramTypes.add(resolve(paramDT));
		}
		ProjectedFunctionType type = new ProjectedFunctionType(returnType, paramTypes);
		typeCache.put(dataType, type);
		return type;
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

	private boolean shouldUseOpaquePointeeStub(DataType pointeeType) {
		if (inclusionSet == null || inclusionSet.contains(pointeeType)) {
			return false;
		}
		return pointeeType instanceof Structure || pointeeType instanceof Union;
	}

	private ProjectedType resolveOpaqueComposite(DataType dataType) {
		ProjectedType cached = typeCache.get(dataType);
		if (cached != null) {
			return cached;
		}
		CompositeKind kind = dataType instanceof Union ? CompositeKind.UNION : CompositeKind.STRUCT;
		ProjectedType opaqueType = new ProjectedOpaqueType(dataType.getName(), kind);
		typeCache.put(dataType, opaqueType);
		return opaqueType;
	}

	/**
	 * Get all unique types in the cache (type pool).
	 */
	public List<ProjectedType> getTypePool() {
		return new ArrayList<>(typeCache.values());
	}

	/**
	 * Clear the type cache (for multi-module analysis).
	 */
	public void clear() {
		typeCache.clear();
	}
}
