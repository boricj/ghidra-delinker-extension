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

import java.util.Objects;

/**
 * Const-qualified type for DWARF: const T.
 * Wraps another type and marks it as const-qualified.
 */
public final class ProjectedConstType implements ProjectedType {
	private final ProjectedType baseType;

	/**
	 * Create a const-qualified type.
	 * 
	 * @param baseType the type being qualified with const
	 */
	public ProjectedConstType(ProjectedType baseType) {
		this.baseType = Objects.requireNonNull(baseType, "baseType cannot be null");
	}

	@Override
	public String getDisplayName() {
		return "const " + baseType.getDisplayName();
	}

	public ProjectedType getBaseType() {
		return baseType;
	}

	@Override
	public boolean equals(Object obj) {
		if (this == obj) {
			return true;
		}
		if (!(obj instanceof ProjectedConstType other)) {
			return false;
		}
		return baseType.equals(other.baseType);
	}

	@Override
	public int hashCode() {
		return Objects.hash(baseType);
	}

	@Override
	public String toString() {
		return String.format("ProjectedConstType(%s)", baseType);
	}
}
