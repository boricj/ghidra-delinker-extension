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
package ghidra.app.util.exporter.elf.debug.model;

import java.util.List;
import java.util.stream.Collectors;

/**
 * Function (subroutine) type for DWARF: {@code DW_TAG_subroutine_type}.
 *
 * <p>Used to represent function-pointer target types. {@code returnType} is
 * null when the function returns void. {@code parameterTypes} contains one
 * entry per non-void parameter; void-only parameter lists are represented as
 * an empty list.
 */
public record ProjectedFunctionType(ProjectedType returnType, List<ProjectedType> parameterTypes)
		implements ProjectedType {

	@Override
	public String getDisplayName() {
		String ret = returnType != null ? returnType.getDisplayName() : "void";
		String params = parameterTypes.stream()
				.map(t -> t != null ? t.getDisplayName() : "?")
				.collect(Collectors.joining(", "));
		return ret + "(" + params + ")";
	}
}
