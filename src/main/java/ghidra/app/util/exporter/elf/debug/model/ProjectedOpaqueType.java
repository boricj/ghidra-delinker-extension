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
 * Opaque declaration-only composite type used for pointer targets.
 */
public final class ProjectedOpaqueType implements ProjectedType {
	private final String name;
	private final CompositeKind kind;

	public ProjectedOpaqueType(String name, CompositeKind kind) {
		this.name = Objects.requireNonNull(name, "name cannot be null");
		this.kind = Objects.requireNonNull(kind, "kind cannot be null");
	}

	@Override
	public String getDisplayName() {
		return (kind == CompositeKind.STRUCT ? "struct " : "union ") + name;
	}

	public String getName() {
		return name;
	}

	public CompositeKind getKind() {
		return kind;
	}

	@Override
	public boolean equals(Object obj) {
		if (this == obj) {
			return true;
		}
		if (!(obj instanceof ProjectedOpaqueType other)) {
			return false;
		}
		return name.equals(other.name) && kind == other.kind;
	}

	@Override
	public int hashCode() {
		return Objects.hash(name, kind);
	}

	@Override
	public String toString() {
		return String.format("ProjectedOpaqueType(%s %s)", kind, name);
	}
}